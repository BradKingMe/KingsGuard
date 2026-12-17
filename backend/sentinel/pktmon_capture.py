"""Windows Packet Monitor API bridge with bounded, in-memory packet streaming."""

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Condition
from time import perf_counter_ns

API_VERSION = 0x00010000
MAX_PACKET_BYTES = 512
FILETIME_UNIX_EPOCH = 11644473600
NETWORK_INTERFACE_SOURCE_KIND = 1
DATASOURCE_BUFFER_INITIAL = 4096
DATASOURCE_BUFFER_MAX = 1024 * 1024


class PacketMonitorDataSourceList(ctypes.Structure):
    """Header for the variable length PACKETMONITOR_DATA_SOURCE_LIST buffer."""

    _fields_ = [
        ("num_data_sources", ctypes.c_uint32),
        ("data_sources", ctypes.c_void_p * 1),
    ]


class PacketMonitorUnavailable(RuntimeError):
    pass


class StreamDataDescriptor(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_uint32),
        ("metadata_offset", ctypes.c_uint32),
        ("packet_offset", ctypes.c_uint32),
        ("packet_length", ctypes.c_uint32),
        ("missed_write_count", ctypes.c_uint32),
        ("missed_read_count", ctypes.c_uint32),
    ]


class StreamMetadata(ctypes.Structure):
    # Match the live realtime stream's 40-byte prefix: MetadataOffset=0 and
    # PacketOffset=40 in the observed Windows descriptor. Including the
    # documented reserved UINT16 here makes ctypes pad the structure to 48.
    _fields_ = [
        ("packet_group_id", ctypes.c_uint64),
        ("packet_count", ctypes.c_uint16),
        ("appearance_count", ctypes.c_uint16),
        ("direction", ctypes.c_uint16),
        ("packet_type", ctypes.c_uint16),
        ("component_id", ctypes.c_uint16),
        ("edge_id", ctypes.c_uint16),
        ("drop_reason", ctypes.c_uint32),
        ("drop_location", ctypes.c_uint32),
        ("processor", ctypes.c_uint16),
        ("timestamp_100ns", ctypes.c_int64),
    ]


STREAM_DATA_CALLBACK = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    None, ctypes.c_void_p, ctypes.POINTER(StreamDataDescriptor)
)
STREAM_EVENT_CALLBACK = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32
)
STREAM_METADATA_SIZE = ctypes.sizeof(StreamMetadata)
CALLBACK_SAMPLE_INTERVAL = 256


class HighWaterQueue(Queue):
    """Track the largest queue depth while Queue already holds its mutex."""

    def __init__(self, *args, **kwargs):
        self.high_water = 0
        super().__init__(*args, **kwargs)

    def _put(self, item):
        super()._put(item)
        depth = len(self.queue)
        if depth > self.high_water:
            self.high_water = depth

    def high_water_snapshot(self):
        with self.mutex:
            return self.high_water


class RealtimeStreamConfiguration(ctypes.Structure):
    _fields_ = [
        ("user_context", ctypes.c_void_p),
        ("event_callback", STREAM_EVENT_CALLBACK),
        ("data_callback", STREAM_DATA_CALLBACK),
        ("buffer_size_multiplier", ctypes.c_uint16),
        ("truncation_size", ctypes.c_uint16),
    ]


@dataclass(frozen=True, slots=True)
class PacketFrame:
    data: bytes
    timestamp_unix: float
    packet_length: int
    packet_group_id: int
    packet_count: int
    appearance_count: int
    direction: int
    packet_type: int
    component_id: int
    missed: int


class PacketMonitorSession:
    """Own one isolated Pktmon session; packet bytes live only in a bounded queue."""

    def __init__(self, *, queue_size=10000, truncation_size=MAX_PACKET_BYTES, api=None):
        self.queue = HighWaterQueue(maxsize=max(1, min(int(queue_size), 20000)))
        self.truncation_size = max(64, min(int(truncation_size), MAX_PACKET_BYTES))
        self.missed = 0
        self.drop_reasons = {
            "empty_descriptor": 0,
            "packet_offset_out_of_bounds": 0,
            "metadata_offset_out_of_bounds": 0,
            "packet_range_out_of_bounds": 0,
            "metadata_range_out_of_bounds": 0,
            "metadata_packet_overlap": 0,
            "queue_full": 0,
            "callback_exception": 0,
            "pending_at_stop": 0,
        }
        self.first_overlap_sample = None
        self.last_callback_exception = None
        self.callback_samples = 0
        self.callback_max_us = 0
        self._callback_count = 0
        self.error: str | None = None
        self._api = api
        self._api_handle = ctypes.c_void_p()
        self._session_handle = ctypes.c_void_p()
        self._stream_handle = ctypes.c_void_p()
        self._active = False
        self._started = False
        self._closing = False
        self._callback_condition = Condition()
        self._callbacks_inflight = 0
        self._queue_overflow_stop = False
        self._data_callback = STREAM_DATA_CALLBACK(self._on_data)
        self._event_callback = STREAM_EVENT_CALLBACK(self._on_event)
        self._configuration = RealtimeStreamConfiguration()
        self._configuration.user_context = None
        self._configuration.event_callback = self._event_callback
        self._configuration.data_callback = self._data_callback
        # Microsoft allows 1-10. Use the largest ring buffer to absorb short
        # scheduling stalls; sustained overload still needs to be reported.
        self._configuration.buffer_size_multiplier = 10
        self._configuration.truncation_size = self.truncation_size

    def _record_drop(self, reason):
        self.missed += 1
        self.drop_reasons[reason] += 1

    @staticmethod
    def _load_api():
        if os.name != "nt":
            raise PacketMonitorUnavailable("Windows Packet Monitor is available only on Windows 10 and 11.")
        system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        path = system_root / "System32" / "PktMonApi.dll"
        if not path.is_file():
            raise PacketMonitorUnavailable("This Windows version does not include Packet Monitor capture support.")
        try:
            library = ctypes.WinDLL(str(path))
        except (OSError, AttributeError) as exc:
            raise PacketMonitorUnavailable("Windows Packet Monitor could not be loaded.") from exc
        return library

    @staticmethod
    def _bind(api):
        signatures = {
            "PacketMonitorInitialize": (
                [ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
                ctypes.c_int32,
            ),
            "PacketMonitorUninitialize": ([ctypes.c_void_p], ctypes.c_int32),
            "PacketMonitorCreateLiveSession": (
                [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)],
                ctypes.c_int32,
            ),
            "PacketMonitorCloseSessionHandle": ([ctypes.c_void_p], ctypes.c_int32),
            "PacketMonitorEnumDataSources": (
                [
                    ctypes.c_void_p,
                    ctypes.c_uint32,
                    ctypes.c_ubyte,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.c_void_p,
                ],
                ctypes.c_int32,
            ),
            "PacketMonitorAddSingleDataSourceToSession": ([ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int32),
            "PacketMonitorCreateRealtimeStream": (
                [ctypes.c_void_p, ctypes.POINTER(RealtimeStreamConfiguration), ctypes.POINTER(ctypes.c_void_p)],
                ctypes.c_int32,
            ),
            "PacketMonitorAttachOutputToSession": ([ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int32),
            "PacketMonitorSetSessionActive": ([ctypes.c_void_p, ctypes.c_ubyte], ctypes.c_int32),
            "PacketMonitorCloseRealtimeStream": ([ctypes.c_void_p], ctypes.c_int32),
        }
        try:
            for name, (args, result) in signatures.items():
                function = getattr(api, name)
                function.argtypes = args
                function.restype = result
        except AttributeError as exc:
            raise PacketMonitorUnavailable("The Windows Packet Monitor API is missing a required function.") from exc
        return api

    @staticmethod
    def _check(result, operation):
        if result == 0:
            return
        code = result & 0xFFFFFFFF
        if code == 0x80070005:
            raise PacketMonitorUnavailable(
                "Packet capture needs Windows administrator permission. Double-click “KingsGuard Network Capture.cmd” in the project folder and approve the Windows prompt."
            )
        if code in {0x80070032, 0x8007051A, 0x80004001}:
            raise PacketMonitorUnavailable(
                "This Windows build does not support KingsGuard's live Packet Monitor session."
            )
        raise PacketMonitorUnavailable(f"Windows Packet Monitor could not {operation} (0x{code:08x}).")

    @classmethod
    def probe(cls):
        """Check the installed API and driver permission without creating an active capture."""
        api = cls._bind(cls._load_api())
        handle = ctypes.c_void_p()
        cls._check(api.PacketMonitorInitialize(API_VERSION, None, ctypes.byref(handle)), "open the capture driver")
        session = ctypes.c_void_p()
        try:
            if not handle:
                raise PacketMonitorUnavailable("Windows Packet Monitor returned an empty driver handle.")
            cls._check(
                api.PacketMonitorCreateLiveSession(handle, "KingsGuard-Permission-Check", ctypes.byref(session)),
                "check capture permission",
            )
            if not session:
                raise PacketMonitorUnavailable("Windows Packet Monitor returned an empty test session handle.")
            cls._filter_session_to_network_interfaces(api, handle, session)
        finally:
            try:
                if session:
                    api.PacketMonitorCloseSessionHandle(session)
            finally:
                api.PacketMonitorUninitialize(handle)
        return True

    @classmethod
    def _filter_session_to_network_interfaces(cls, api, api_handle, session_handle):
        """Limit this session to visible NIC sources, avoiding repeated stack-layer copies."""
        capacity = DATASOURCE_BUFFER_INITIAL
        source_buffer = None
        result = -1
        for _ in range(4):
            source_buffer = ctypes.create_string_buffer(capacity)
            bytes_needed = ctypes.c_size_t()
            result = api.PacketMonitorEnumDataSources(
                api_handle,
                NETWORK_INTERFACE_SOURCE_KIND,
                0,  # showHidden=false suppresses duplicate IDs, as required for selection.
                capacity,
                ctypes.byref(bytes_needed),
                ctypes.cast(source_buffer, ctypes.c_void_p),
            )
            if result == 0:
                break
            required = int(bytes_needed.value)
            if required <= capacity:
                cls._check(result, "enumerate network interfaces")
            if required > DATASOURCE_BUFFER_MAX:
                raise PacketMonitorUnavailable("Windows Packet Monitor returned an oversized network-interface list.")
            capacity = required
        else:
            cls._check(result, "enumerate network interfaces")

        header = ctypes.cast(source_buffer, ctypes.POINTER(PacketMonitorDataSourceList)).contents
        count = int(header.num_data_sources)
        pointer_offset = PacketMonitorDataSourceList.data_sources.offset
        if count == 0:
            raise PacketMonitorUnavailable(
                "Windows Packet Monitor did not report any network-interface sources. Capture was not started."
            )
        if count > (capacity - pointer_offset) // ctypes.sizeof(ctypes.c_void_p):
            raise PacketMonitorUnavailable("Windows Packet Monitor returned an invalid network-interface list.")
        source_pointers = (ctypes.c_void_p * count).from_buffer(source_buffer, pointer_offset)
        if any(not pointer for pointer in source_pointers):
            raise PacketMonitorUnavailable("Windows Packet Monitor returned an invalid network-interface source.")

        for source_pointer in source_pointers:
            cls._check(
                api.PacketMonitorAddSingleDataSourceToSession(session_handle, source_pointer),
                "restrict capture to a network interface",
            )
        # Keep the output buffer alive until all driver-owned source pointers are applied.
        return count

    def start(self, session_name="KingsGuard-Network"):
        if self._started:
            return
        self._closing = False
        self._queue_overflow_stop = False
        self.error = None
        self._api = self._bind(self._api or self._load_api())
        try:
            self._check(
                self._api.PacketMonitorInitialize(API_VERSION, None, ctypes.byref(self._api_handle)),
                "open the capture driver",
            )
            self._check(
                self._api.PacketMonitorCreateLiveSession(
                    self._api_handle, session_name[:128], ctypes.byref(self._session_handle)
                ),
                "create a capture session",
            )
            self._filter_session_to_network_interfaces(self._api, self._api_handle, self._session_handle)
            self._check(
                self._api.PacketMonitorCreateRealtimeStream(
                    self._api_handle, ctypes.byref(self._configuration), ctypes.byref(self._stream_handle)
                ),
                "create the live packet stream",
            )
            self._check(
                self._api.PacketMonitorAttachOutputToSession(self._session_handle, self._stream_handle),
                "attach the packet stream",
            )
            self._check(self._api.PacketMonitorSetSessionActive(self._session_handle, 1), "start packet monitoring")
            self._active = True
            self._started = True
        except Exception:
            self.stop()
            raise

    def _on_data(self, _context, descriptor_ptr):
        self._callback_count += 1
        sampled = self._callback_count % CALLBACK_SAMPLE_INTERVAL == 0
        started_ns = perf_counter_ns() if sampled else 0
        entered = False
        try:
            with self._callback_condition:
                if self._closing:
                    self._record_drop("queue_full" if self._queue_overflow_stop else "pending_at_stop")
                    return
                self._callbacks_inflight += 1
                entered = True
            if self.error:
                return
            descriptor = descriptor_ptr.contents
            if not descriptor.data or descriptor.packet_length <= 0:
                self._record_drop("empty_descriptor")
                return
            packet_offset = descriptor.packet_offset
            metadata_offset = descriptor.metadata_offset
            captured_length = min(descriptor.packet_length, self.truncation_size)
            metadata_end = metadata_offset + STREAM_METADATA_SIZE
            packet_end = packet_offset + captured_length
            if packet_offset > descriptor.data_size:
                self._record_drop("packet_offset_out_of_bounds")
                return
            if metadata_offset > descriptor.data_size:
                self._record_drop("metadata_offset_out_of_bounds")
                return
            if packet_end > descriptor.data_size:
                self._record_drop("packet_range_out_of_bounds")
                return
            if metadata_end > descriptor.data_size:
                self._record_drop("metadata_range_out_of_bounds")
                return
            if packet_offset < metadata_end and metadata_offset < packet_end:
                if self.first_overlap_sample is None:
                    self.first_overlap_sample = {
                        "data_size": int(descriptor.data_size),
                        "packet_offset": int(packet_offset),
                        "packet_length": int(descriptor.packet_length),
                        "captured_length": int(captured_length),
                        "metadata_offset": int(metadata_offset),
                        "metadata_size": int(STREAM_METADATA_SIZE),
                    }
                self._record_drop("metadata_packet_overlap")
                return
            packet_ptr = descriptor.data + packet_offset
            metadata_ptr = ctypes.cast(descriptor.data + metadata_offset, ctypes.POINTER(StreamMetadata))
            metadata = metadata_ptr.contents
            frame = PacketFrame(
                data=ctypes.string_at(packet_ptr, captured_length),
                timestamp_unix=metadata.timestamp_100ns / 10_000_000 - FILETIME_UNIX_EPOCH,
                packet_length=min(65535, descriptor.packet_length),
                packet_group_id=metadata.packet_group_id,
                packet_count=metadata.packet_count,
                appearance_count=metadata.appearance_count,
                direction=metadata.direction,
                packet_type=metadata.packet_type,
                component_id=metadata.component_id,
                missed=descriptor.missed_write_count + descriptor.missed_read_count,
            )
            try:
                self.queue.put_nowait(frame)
            except Full:
                self._record_drop("queue_full")
                with self._callback_condition:
                    self._queue_overflow_stop = True
                    self._closing = True
                self.error = "Packet Monitor stopped because its bounded reader queue overflowed."
        except BaseException as exc:
            self.last_callback_exception = type(exc).__name__[:80]
            self._record_drop("callback_exception")
        finally:
            if entered:
                with self._callback_condition:
                    self._callbacks_inflight -= 1
                    if not self._callbacks_inflight:
                        self._callback_condition.notify_all()
            if sampled:
                self.callback_samples += 1
                elapsed_us = (perf_counter_ns() - started_ns) // 1000
                if elapsed_us > self.callback_max_us:
                    self.callback_max_us = elapsed_us

    def _on_event(self, _context, _info, event_kind):
        if event_kind == 2:
            self.error = "Windows Packet Monitor ended the live packet stream unexpectedly."

    def stop(self, *, discard_pending=True):
        api = self._api
        if api is None:
            return
        if self._active and self._session_handle:
            try:
                api.PacketMonitorSetSessionActive(self._session_handle, 0)
            except (OSError, ValueError):
                pass
        self._active = False
        if self._stream_handle:
            try:
                api.PacketMonitorCloseRealtimeStream(self._stream_handle)
            except (OSError, ValueError):
                pass
        self._stream_handle = ctypes.c_void_p()
        # Let callbacks already in progress, including a final callback during
        # deactivation, enqueue their bounded frame before closing the gate.
        with self._callback_condition:
            self._closing = True
            while self._callbacks_inflight:
                self._callback_condition.wait()
        if self._session_handle:
            try:
                api.PacketMonitorCloseSessionHandle(self._session_handle)
            except (OSError, ValueError):
                pass
        self._session_handle = ctypes.c_void_p()
        if self._api_handle:
            try:
                api.PacketMonitorUninitialize(self._api_handle)
            except (OSError, ValueError):
                pass
        self._api_handle = ctypes.c_void_p()
        self._started = False
        if discard_pending:
            while True:
                try:
                    self.queue.get_nowait()
                except Empty:
                    break
                else:
                    self._record_drop("pending_at_stop")

    def read(self, timeout=0.25):
        return self.queue.get(timeout=timeout)

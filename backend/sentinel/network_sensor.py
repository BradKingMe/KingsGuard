"""Opt-in Windows Packet Monitor metadata forwarder; packet bytes stay in memory."""

import argparse
import hashlib
import json
import os
import queue
import sys
import threading
import time
from collections import OrderedDict

import httpx

from .network_capture import PKTMON_INTERFACE
from .packet_decoder import decode_frame
from .pktmon_capture import PacketMonitorSession, PacketMonitorUnavailable
from .windows_sensor import send_batch, send_heartbeat

BATCH_SIZE = 250
MAX_PENDING = 10000
MAX_RECENT = 20000
COALESCE_WINDOW_SECONDS = 1.0
COALESCIBLE_OPERATIONS = frozenset({"tcp_syn", "tls_client_hello", "udp_datagram", "icmp_echo", "dns_query"})


def watch_parent_pipe(stop_event):
    try:
        sys.stdin.buffer.read(1)
    finally:
        stop_event.set()


def _event_fingerprint(frame, event):
    packet_key = frame.packet_group_id or hashlib.sha256(frame.data).hexdigest()
    return (
        packet_key,
        event.get("event_type"),
        event.get("operation"),
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dst_ip"),
        event.get("dst_port"),
        event.get("domain"),
    )


def _flow_fingerprint(event):
    """Identify repeated normalized observations without retaining packet bytes."""
    event_type = event.get("event_type")
    operation = event.get("operation")
    if event.get("source") != "network" or operation not in COALESCIBLE_OPERATIONS:
        return None
    if event_type == "dns_query":
        if operation != "dns_query":
            return None
    elif event_type != "network_connection" or operation == "dns_query":
        return None
    return (
        event.get("host"),
        event.get("event_type"),
        event.get("operation"),
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dst_ip"),
        event.get("dst_port"),
        event.get("domain"),
        event.get("service"),
    )


class FlowCoalescer:
    """Coalesce repeat metadata briefly while preserving counts and destination tuples."""

    def __init__(self, *, window_seconds=COALESCE_WINDOW_SECONDS, max_items=MAX_RECENT):
        self.window_seconds = max(0.0, float(window_seconds))
        self.max_items = max(1, int(max_items))
        self.pending = OrderedDict()

    @staticmethod
    def _summary(event):
        summary = dict(event)
        summary["observed_packets"] = 1
        summary["bytes_observed_total"] = int(event.get("bytes_observed") or 0)
        summary["last_seen"] = event["timestamp"]
        return summary

    def add(self, event, observed_at):
        key = _flow_fingerprint(event)
        if key is None:
            return [event], 0

        ready = []
        entry = self.pending.get(key)
        if entry and observed_at - entry["first_seen"] < self.window_seconds:
            summary = entry["event"]
            if summary["observed_packets"] >= 1_000_000:
                ready.append(self.pending.pop(key)["event"])
                self.pending[key] = {"first_seen": observed_at, "event": self._summary(event)}
                return ready, 0
            summary["observed_packets"] += 1
            summary["bytes_observed_total"] += int(event.get("bytes_observed") or 0)
            summary["last_seen"] = max(summary["last_seen"], event["timestamp"])
            return ready, 1
        if entry:
            ready.append(self.pending.pop(key)["event"])
        while len(self.pending) >= self.max_items:
            _, oldest = self.pending.popitem(last=False)
            ready.append(oldest["event"])
        self.pending[key] = {"first_seen": observed_at, "event": self._summary(event)}
        return ready, 0

    def flush_expired(self, observed_at):
        ready = []
        while self.pending:
            key, entry = next(iter(self.pending.items()))
            if observed_at - entry["first_seen"] < self.window_seconds:
                break
            self.pending.pop(key)
            ready.append(entry["event"])
        return ready

    def flush_all(self):
        ready = []
        while self.pending:
            _, entry = self.pending.popitem(last=False)
            ready.append(entry["event"])
        return ready


def _driver_missed_packets(frames):
    """Sum Packet Monitor's per-descriptor missed-before-this-packet counters."""
    return sum(max(0, int(frame.missed)) for frame in frames)


def _capture_metrics(session):
    return {
        "reader_queue_depth": session.queue.qsize(),
        "reader_queue_high_water": session.queue.high_water_snapshot(),
        "reader_queue_capacity": session.queue.maxsize,
        "callback_samples": session.callback_samples,
        "callback_max_us": session.callback_max_us,
    }


def _batch_failure_label(exc):
    """Return a safe category without exposing response bodies or URLs."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"http_status_{exc.response.status_code}"
    if isinstance(exc, httpx.TimeoutException):
        return "request_timeout"
    if isinstance(exc, httpx.ConnectError):
        return "connection_failed"
    if isinstance(exc, RuntimeError):
        return "invalid_acknowledgement"
    if isinstance(exc, ValueError):
        return "invalid_response"
    return "request_failed"


def _drop_diagnostic(session):
    labels = {
        "empty_descriptor": "empty descriptors",
        "packet_offset_out_of_bounds": "packet offsets beyond buffer",
        "metadata_offset_out_of_bounds": "metadata offsets beyond buffer",
        "packet_range_out_of_bounds": "packet ranges beyond buffer",
        "metadata_range_out_of_bounds": "metadata ranges beyond buffer",
        "metadata_packet_overlap": "overlapping packet and metadata ranges",
        "queue_full": "collector packet queue overflow",
        "callback_exception": f"callback errors ({session.last_callback_exception or 'unknown'})",
        "pending_at_stop": "frames pending at stop",
    }
    failures = [(count, labels[reason]) for reason, count in session.drop_reasons.items() if count]
    if not failures:
        return None
    failures.sort(reverse=True)
    details = ", ".join(f"{count} {label}" for count, label in failures[:4])
    overlap_sample = session.first_overlap_sample
    if session.drop_reasons["metadata_packet_overlap"] and overlap_sample:
        details += (
            "; sample data_size="
            f"{overlap_sample['data_size']} packet="
            f"{overlap_sample['packet_offset']}+{overlap_sample['captured_length']}"
            f"/{overlap_sample['packet_length']} metadata="
            f"{overlap_sample['metadata_offset']}+{overlap_sample['metadata_size']}"
        )
    total = sum(count for count, _ in failures)
    noun = "frame" if total == 1 else "frames"
    return f"Capture callback did not process {total} {noun}: {details}"[:240]


def run_sensor(args):
    secret = os.environ.get("SENTINEL_SENSOR_SECRET", "")
    if len(secret) < 32:
        raise ValueError("Network sensor signing secret is unavailable")
    if args.interface_id != PKTMON_INTERFACE["id"]:
        raise ValueError("Network capture is restricted to the built-in local-adapters source")
    stop_event = threading.Event()
    threading.Thread(target=watch_parent_pipe, args=(stop_event,), daemon=True, name="kg-parent-watch").start()
    session = PacketMonitorSession(queue_size=MAX_PENDING, truncation_size=512)
    event_queue = queue.Queue(maxsize=MAX_PENDING)
    counters = {
        "packets_seen": 0,
        "events_forwarded": 0,
        "events_coalesced": 0,
        "dropped": 0,
        "frames_dropped": 0,
        "events_queued": 0,
        "events_dropped": 0,
        "events_pending_at_stop": 0,
        "send_attempts": 0,
        "send_failures": 0,
        "last_send_error": None,
        "driver_missed": 0,
    }
    recent = OrderedDict()
    coalescer = FlowCoalescer()
    try:
        session.start(f"KingsGuard-{args.sensor_id}"[:128])
    except PacketMonitorUnavailable:
        raise
    client = httpx.Client(trust_env=False, follow_redirects=False, timeout=8)
    pending = []
    last_flush = time.monotonic()
    last_heartbeat = 0.0
    last_status = 0.0
    retry_at = 0.0
    retry_delay = 1.0
    capture_error = None
    missed_snapshot = session.missed

    def enqueue(events):
        for event in events:
            try:
                event_queue.put_nowait(event)
            except queue.Full:
                counters["dropped"] += 1
                counters["events_dropped"] += 1
            else:
                counters["events_queued"] += 1

    def record_frame_drops(count):
        count = max(0, int(count))
        counters["dropped"] += count
        counters["frames_dropped"] += count

    def record_send_failure(exc):
        counters["send_failures"] += 1
        counters["last_send_error"] = _batch_failure_label(exc)

    def process_frames(frames):
        counters["packets_seen"] += len(frames)
        counters["driver_missed"] += _driver_missed_packets(frames)
        for frame in frames:
            try:
                packet = decode_frame(frame, args.asset_id)
                if packet is None:
                    continue
                for event in packet.events:
                    fingerprint = _event_fingerprint(frame, event)
                    if fingerprint in recent:
                        continue
                    observed_at = time.monotonic()
                    recent[fingerprint] = observed_at
                    while recent and (len(recent) > MAX_RECENT or observed_at - next(iter(recent.values())) > 10):
                        recent.popitem(last=False)
                    ready, coalesced = coalescer.add(event, observed_at)
                    counters["events_coalesced"] += coalesced
                    enqueue(ready)
            except (OverflowError, TypeError, ValueError):
                counters["dropped"] += 1
                counters["frames_dropped"] += 1
        enqueue(coalescer.flush_expired(time.monotonic()))

    try:
        while not stop_event.is_set() and not session.error:
            try:
                frame = session.read(timeout=0.1)
                frames = [frame]
                while len(frames) < 250:
                    try:
                        frames.append(session.read(timeout=0))
                    except queue.Empty:
                        break
            except queue.Empty:
                frames = []
            process_frames(frames)

            current_missed = session.missed
            record_frame_drops(current_missed - missed_snapshot)
            missed_snapshot = current_missed
            now = time.monotonic()
            while len(pending) < BATCH_SIZE:
                try:
                    pending.append(event_queue.get_nowait())
                except queue.Empty:
                    break
            if (len(pending) >= BATCH_SIZE or (pending and now - last_flush >= 1)) and now >= retry_at:
                batch = pending[:BATCH_SIZE]
                counters["send_attempts"] += 1
                try:
                    result = send_batch(client, args.api_url, args.sensor_id, secret, batch)
                    counters["events_forwarded"] += result.get("accepted", 0) + result.get("duplicates", 0)
                    del pending[: len(batch)]
                    retry_delay, retry_at = 1.0, 0.0
                    last_flush = now
                except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                    record_send_failure(exc)
                    retry_at = now + retry_delay
                    retry_delay = min(30.0, retry_delay * 2)
            if now - last_heartbeat >= 60:
                last_heartbeat = now
                try:
                    send_heartbeat(client, args.api_url, args.sensor_id, secret)
                except (httpx.HTTPError, RuntimeError, ValueError):
                    pass
            if now - last_status >= 3:
                status = {"status": "running", **counters, **_capture_metrics(session)}
                diagnostic = _drop_diagnostic(session)
                if diagnostic:
                    status["error"] = diagnostic
                print(json.dumps(status, separators=(",", ":")), flush=True)
                last_status = now

        if session.error:
            capture_error = session.error
    finally:
        # Stop packet arrival but preserve its bounded reader queue so queued
        # callbacks can be analyzed before the final loss counters are emitted.
        session.stop(discard_pending=False)
        missed_snapshot = session.missed
        record_frame_drops(
            max(0, missed_snapshot - current_missed) if "current_missed" in locals() else missed_snapshot
        )
    while True:
        try:
            process_frames([session.read(timeout=0)])
        except queue.Empty:
            break
    enqueue(coalescer.flush_all())
    try:
        deadline = time.monotonic() + 8
        while (pending or not event_queue.empty()) and time.monotonic() < deadline:
            while len(pending) < BATCH_SIZE:
                try:
                    pending.append(event_queue.get_nowait())
                except queue.Empty:
                    break
            if not pending:
                break
            counters["send_attempts"] += 1
            try:
                result = send_batch(client, args.api_url, args.sensor_id, secret, pending[:BATCH_SIZE])
                counters["events_forwarded"] += result.get("accepted", 0) + result.get("duplicates", 0)
                del pending[:BATCH_SIZE]
            except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                record_send_failure(exc)
                time.sleep(0.25)
        counters["events_pending_at_stop"] = len(pending) + event_queue.qsize()
        counters["dropped"] += counters["events_pending_at_stop"]
        counters["events_dropped"] += counters["events_pending_at_stop"]
        if capture_error:
            diagnostic = _drop_diagnostic(session)
            if diagnostic:
                capture_error = f"{capture_error} {diagnostic}"[:240]
            print(
                json.dumps(
                    {"status": "failed", "error": capture_error[:240], **counters, **_capture_metrics(session)},
                    separators=(",", ":"),
                ),
                flush=True,
            )
            return 1
        status = {"status": "stopped", **counters, **_capture_metrics(session)}
        diagnostic = _drop_diagnostic(session)
        if diagnostic:
            status["error"] = diagnostic
        print(json.dumps(status, separators=(",", ":")), flush=True)
        return 0
    finally:
        client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="KingsGuard passive Windows Packet Monitor metadata capture")
    parser.add_argument("--api-url", required=True)
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument("--asset-id", required=True)
    parser.add_argument("--interface-id", required=True)
    parser.add_argument("--stop-on-stdin-close", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not args.stop_on_stdin_close:
        parser.error("This collector is started by KingsGuard's local network control")
    try:
        return run_sensor(args)
    except (OSError, RuntimeError, ValueError, PacketMonitorUnavailable) as exc:
        message = str(exc)[:240]
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error": message,
                    "packets_seen": 0,
                    "events_forwarded": 0,
                    "events_coalesced": 0,
                    "frames_dropped": 0,
                    "events_queued": 0,
                    "events_dropped": 0,
                    "events_pending_at_stop": 0,
                    "send_attempts": 0,
                    "send_failures": 0,
                    "last_send_error": None,
                    "reader_queue_depth": 0,
                    "reader_queue_high_water": 0,
                    "reader_queue_capacity": 0,
                    "callback_samples": 0,
                    "callback_max_us": 0,
                    "dropped": 0,
                    "driver_missed": 0,
                },
                separators=(",", ":"),
            ),
            flush=True,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Bounded encrypted local outbox for signed sensor telemetry."""

import hashlib
import hmac
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

SPOOL_VERSION = 1
MAX_SPOOL_BYTES = 64 * 1024 * 1024
MAX_BATCH_EVENTS = 100
MAX_BATCH_PLAINTEXT_BYTES = 2 * 1024 * 1024
# Fernet's authenticated base64 envelope expands large batches by roughly one
# third. Keep a simple bound that safely accommodates both Fernet and DPAPI.
MAX_BATCH_CIPHERTEXT_BYTES = MAX_BATCH_PLAINTEXT_BYTES * 2
MAX_FLUSH_BATCHES = 200
SPOOL_NAME = re.compile(r"^(\d{8}T\d{6}\.\d{6}Z)-(\d{3})-([a-f0-9]{64})\.kgspool$")


class TelemetrySpoolError(RuntimeError):
    """Base error for outbox integrity, capacity, or acknowledgement failures."""


class TelemetrySpoolFull(TelemetrySpoolError):
    """The outbox reached its configured disk bound."""


class TelemetrySpoolCorrupt(TelemetrySpoolError):
    """The outbox contains a file that cannot be trusted or decoded."""


def _dpapi_protect(value):
    if os.name != "nt":
        raise RuntimeError("The Windows telemetry spool requires Windows DPAPI")
    import win32crypt

    return win32crypt.CryptProtectData(value, "KingsGuard event outbox", None, None, None, 0x1)


def _dpapi_unprotect(value):
    if os.name != "nt":
        raise RuntimeError("The Windows telemetry spool requires Windows DPAPI")
    import win32crypt

    _description, plaintext = win32crypt.CryptUnprotectData(value, None, None, None, 0x1)
    return plaintext


def _is_reparse_point(path, info):
    is_junction = getattr(path, "is_junction", None)
    attributes = getattr(info, "st_file_attributes", 0)
    return (
        path.is_symlink()
        or bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
        or bool(is_junction and is_junction())
    )


class EncryptedEventSpool:
    """Persist normalized batches before source cursors can advance.

    Windows uses user-scoped DPAPI by default. Other platforms may inject an
    authenticated encryption provider, such as a locally protected Fernet key.
    The directory must be private to the sensor identity.
    """

    def __init__(self, directory, sensor_id, asset_id, *, max_bytes=MAX_SPOOL_BYTES, protect=None, unprotect=None):
        if not isinstance(sensor_id, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", sensor_id):
            raise ValueError("Sensor spool identity is invalid")
        if not isinstance(asset_id, str) or not re.fullmatch(r"[a-zA-Z0-9_.:@-]{1,120}", asset_id):
            raise ValueError("Sensor spool asset scope is invalid")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_SPOOL_BYTES:
            raise ValueError("Sensor spool size must be between one byte and 64 MiB")
        if (protect is None) != (unprotect is None):
            raise ValueError("Spool protection and unprotection functions must be supplied together")
        self.directory = Path(directory)
        self.sensor_id = sensor_id
        self.asset_id = asset_id
        self.max_bytes = max_bytes
        self._protect = protect or _dpapi_protect
        self._unprotect = unprotect or _dpapi_unprotect

    def _ensure_directory(self):
        for parent in reversed((self.directory, *self.directory.parents)):
            try:
                info = parent.lstat()
            except FileNotFoundError:
                continue
            if _is_reparse_point(parent, info) or not stat.S_ISDIR(info.st_mode):
                raise TelemetrySpoolCorrupt("Sensor spool path must contain only real directories")
        self.directory.mkdir(parents=True, exist_ok=True)
        info = self.directory.lstat()
        if _is_reparse_point(self.directory, info) or not stat.S_ISDIR(info.st_mode):
            raise TelemetrySpoolCorrupt("Sensor spool path must be a real directory")
        if os.name != "nt":
            os.chmod(self.directory, 0o700)

    @staticmethod
    def _regular_file(path, maximum):
        try:
            info = path.lstat()
        except OSError as exc:
            raise TelemetrySpoolCorrupt("Sensor spool file is unavailable") from exc
        if _is_reparse_point(path, info) or not stat.S_ISREG(info.st_mode):
            raise TelemetrySpoolCorrupt("Sensor spool files must be regular, non-linked files")
        if info.st_size > maximum:
            raise TelemetrySpoolCorrupt("Sensor spool file exceeded its safe size limit")
        return info

    @staticmethod
    def _batch_time(events):
        instants = []
        for event in events:
            timestamp = event.get("timestamp")
            if not isinstance(timestamp, str):
                raise ValueError("Sensor spool event timestamp is invalid")
            try:
                parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("Sensor spool event timestamp is invalid") from exc
            if parsed.tzinfo is None:
                raise ValueError("Sensor spool event timestamp must include a timezone")
            instants.append(parsed.astimezone(timezone.utc))
        return min(instants).strftime("%Y%m%dT%H%M%S.%fZ")

    def _files(self, *, clean_temporary=True):
        self._ensure_directory()
        entries = sorted(self.directory.iterdir(), key=lambda item: item.name)
        spool_files = []
        for path in entries:
            if path.name.endswith(".tmp"):
                self._regular_file(path, MAX_BATCH_CIPHERTEXT_BYTES)
                if clean_temporary:
                    path.unlink()
                continue
            match = SPOOL_NAME.fullmatch(path.name)
            if not match:
                raise TelemetrySpoolCorrupt("Sensor spool directory contains an unexpected file")
            event_count = int(match.group(2))
            if not 1 <= event_count <= MAX_BATCH_EVENTS:
                raise TelemetrySpoolCorrupt("Sensor spool batch has an invalid event count")
            self._regular_file(path, MAX_BATCH_CIPHERTEXT_BYTES)
            spool_files.append((path, event_count))
        return spool_files

    def stats(self):
        files = self._files()
        total_bytes = sum(path.stat().st_size for path, _count in files)
        total_events = sum(count for _path, count in files)
        return {"batches": len(files), "events": total_events, "bytes": total_bytes, "capacity_bytes": self.max_bytes}

    def _decode(self, path, expected_count):
        self._regular_file(path, MAX_BATCH_CIPHERTEXT_BYTES)
        try:
            plaintext = self._unprotect(path.read_bytes())
            if not isinstance(plaintext, bytes) or len(plaintext) > MAX_BATCH_PLAINTEXT_BYTES:
                raise ValueError("invalid plaintext size")
            value = json.loads(plaintext)
        except Exception as exc:  # DPAPI, decoding, and malformed input all fail closed.
            raise TelemetrySpoolCorrupt("Sensor spool batch could not be authenticated or decoded") from exc
        events = value.get("events") if isinstance(value, dict) else None
        if (
            not isinstance(value, dict)
            or value.get("version") != SPOOL_VERSION
            or value.get("sensor_id") != self.sensor_id
            or value.get("asset_id") != self.asset_id
            or not isinstance(events, list)
            or len(events) != expected_count
            or not 1 <= len(events) <= MAX_BATCH_EVENTS
            or any(not isinstance(event, dict) or event.get("host") != self.asset_id for event in events)
            or any(not isinstance(event.get("id"), str) or not event["id"] for event in events)
        ):
            raise TelemetrySpoolCorrupt("Sensor spool batch does not match its enrolled sensor and asset")
        canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_digest = hashlib.sha256(canonical).hexdigest()
        match = SPOOL_NAME.fullmatch(path.name)
        if not match or not hmac.compare_digest(match.group(3), expected_digest):
            raise TelemetrySpoolCorrupt("Sensor spool batch integrity check failed")
        return events

    def enqueue(self, events):
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_BATCH_EVENTS:
            raise ValueError("Sensor spool batches must contain between one and 100 events")
        if any(not isinstance(event, dict) or event.get("host") != self.asset_id for event in events):
            raise ValueError("Sensor spool batch contains an event outside its enrolled asset")
        if any(not isinstance(event.get("id"), str) or not event["id"] for event in events):
            raise ValueError("Sensor spool batch contains an invalid event ID")
        batch_time = self._batch_time(events)
        value = {"version": SPOOL_VERSION, "sensor_id": self.sensor_id, "asset_id": self.asset_id, "events": events}
        plaintext = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(plaintext) > MAX_BATCH_PLAINTEXT_BYTES:
            raise TelemetrySpoolFull("Sensor spool batch exceeded its safe size limit")
        digest = hashlib.sha256(plaintext).hexdigest()
        path = self.directory / f"{batch_time}-{len(events):03d}-{digest}.kgspool"
        files = self._files()
        if path.exists():
            stored = self._decode(path, len(events))
            if stored != events:
                raise TelemetrySpoolCorrupt("Sensor spool batch identifier was reused with different data")
            return {"events": len(events), "added": False}
        current_size = sum(file.stat().st_size for file, _count in files)
        try:
            ciphertext = self._protect(plaintext)
        except Exception as exc:
            raise TelemetrySpoolError("Sensor spool encryption failed") from exc
        if not isinstance(ciphertext, bytes) or not ciphertext or len(ciphertext) > MAX_BATCH_CIPHERTEXT_BYTES:
            raise TelemetrySpoolError("Sensor spool encryption returned invalid data")
        if current_size + len(ciphertext) > self.max_bytes:
            raise TelemetrySpoolFull("Sensor spool is full; source cursor was not advanced")
        temporary = self.directory / f"{path.name}.{uuid.uuid4().hex}.tmp"
        try:
            with temporary.open("xb") as stream:
                stream.write(ciphertext)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except FileExistsError:
            temporary.unlink(missing_ok=True)
            stored = self._decode(path, len(events))
            if stored != events:
                raise TelemetrySpoolCorrupt("Sensor spool batch identifier was reused with different data") from None
            return {"events": len(events), "added": False}
        except OSError as exc:
            temporary.unlink(missing_ok=True)
            raise TelemetrySpoolError("Sensor spool batch could not be committed to disk") from exc
        return {"events": len(events), "added": True}

    def flush(self, send, *, max_batches=20):
        if (
            isinstance(max_batches, bool)
            or not isinstance(max_batches, int)
            or not 1 <= max_batches <= MAX_FLUSH_BATCHES
        ):
            raise ValueError("Sensor spool flush batch limit is invalid")
        acknowledged = 0
        sent_batches = 0
        for path, count in self._files()[:max_batches]:
            events = self._decode(path, count)
            result = send(events)
            accepted = result.get("accepted") if isinstance(result, dict) else None
            duplicates = result.get("duplicates") if isinstance(result, dict) else None
            if (
                not isinstance(result, dict)
                or result.get("status") != "queued"
                or isinstance(accepted, bool)
                or not isinstance(accepted, int)
                or isinstance(duplicates, bool)
                or not isinstance(duplicates, int)
                or accepted < 0
                or duplicates < 0
                or accepted + duplicates != count
            ):
                raise TelemetrySpoolError("KingsGuard did not acknowledge every event in the queued batch")
            path.unlink()
            acknowledged += count
            sent_batches += 1
        return {"acknowledged_events": acknowledged, "acknowledged_batches": sent_batches, **self.stats()}

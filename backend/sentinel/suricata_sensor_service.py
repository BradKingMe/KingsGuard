"""Continuous, passive Suricata EVE sensor for Linux hosts."""

import argparse
import base64
import getpass
import json
import os
import re
import stat
import sys
import time
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .adapters.suricata import MAX_EVE_LINE_BYTES, normalize_eve_line
from .schemas import SensorPairingResponse
from .sensor_transport import heartbeat_outbox_status, send_batch, send_heartbeat, validate_sensor_url
from .telemetry_spool import (
    MAX_BATCH_EVENTS,
    EncryptedEventSpool,
    TelemetrySpoolCorrupt,
    TelemetrySpoolError,
)

CONFIG_VERSION = 1
MAX_CONFIG_BYTES = 8192
MAX_STATE_BYTES = 4096
MAX_LINES_PER_CYCLE = 500
MAX_READ_BYTES_PER_CYCLE = 4 * 1024 * 1024
DEFAULT_CONFIG = Path("/etc/kingsguard/suricata-sensor.json")
DEFAULT_KEY = Path("/etc/kingsguard/sensor.key")
DEFAULT_STATE_DIR = Path("/var/lib/kingsguard-suricata")
SENSOR_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")
ASSET_PATTERN = re.compile(r"^[a-zA-Z0-9_.:@-]{1,120}$")


class SuricataSensorConfig(BaseModel):
    """One sensor, one authorized asset and a fixed passive EVE file source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(ge=1, le=1)
    api_url: str = Field(min_length=9, max_length=2048)
    sensor_id: str = Field(min_length=1, max_length=80)
    asset_id: str = Field(min_length=1, max_length=120)
    eve_path: str = Field(min_length=1, max_length=2048)
    encrypted_secret: str = Field(min_length=80, max_length=8192, repr=False)
    ca_bundle: str | None = Field(default=None, max_length=2048)

    @field_validator("api_url")
    @classmethod
    def validate_api_url(cls, value):
        normalized = validate_sensor_url(value)
        parsed = urlparse(normalized)
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("Non-loopback sensor gateways require HTTPS")
        return normalized

    @field_validator("sensor_id")
    @classmethod
    def validate_sensor_id(cls, value):
        if not SENSOR_PATTERN.fullmatch(value):
            raise ValueError("Sensor ID contains unsupported characters")
        return value

    @field_validator("asset_id")
    @classmethod
    def validate_asset_id(cls, value):
        if not ASSET_PATTERN.fullmatch(value):
            raise ValueError("Asset ID contains unsupported characters")
        return value

    @field_validator("eve_path")
    @classmethod
    def validate_eve_path(cls, value):
        path = Path(value)
        if not (path.is_absolute() or PurePosixPath(value).is_absolute()) or "\x00" in value:
            raise ValueError("Suricata EVE path must be absolute")
        return str(path)

    @field_validator("ca_bundle")
    @classmethod
    def validate_ca_bundle(cls, value):
        if value is None:
            return value
        path = Path(value)
        _regular_file(path, 1024 * 1024)
        if not (path.is_absolute() or PurePosixPath(value).is_absolute()):
            raise ValueError("CA bundle path must be absolute")
        return str(path)

    @field_validator("encrypted_secret")
    @classmethod
    def validate_encrypted_secret(cls, value):
        try:
            decoded = base64.urlsafe_b64decode(value.encode("ascii"))
        except (ValueError, UnicodeError) as exc:
            raise ValueError("Encrypted sensor credential is malformed") from exc
        if len(decoded) < 64 or len(decoded) > 4096:
            raise ValueError("Encrypted sensor credential has an invalid size")
        return value


def _regular_file(path, maximum):
    path = Path(path)
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("Sensor file is unavailable") from exc
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
        raise ValueError("Sensor file must be a bounded regular file")
    return info


def _atomic_private_write(path, content, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError("Sensor configuration directory cannot be a symbolic link")
    temporary = path.with_name(path.name + ".tmp")
    if temporary.exists() or temporary.is_symlink():
        raise ValueError("A temporary sensor file already exists and must be reviewed")
    if path.exists() or path.is_symlink():
        _regular_file(path, MAX_CONFIG_BYTES)
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            os.chmod(path, mode)
    finally:
        temporary.unlink(missing_ok=True)


def load_fernet(key_path):
    info = _regular_file(key_path, 256)
    if os.name != "nt" and info.st_mode & 0o027:
        raise ValueError("Sensor encryption key permissions must exclude group write and all other access")
    key = Path(key_path).read_bytes().strip()
    try:
        return Fernet(key)
    except (ValueError, TypeError) as exc:
        raise ValueError("Sensor encryption key is invalid") from exc


def load_config(config_path=DEFAULT_CONFIG, key_path=DEFAULT_KEY):
    _regular_file(config_path, MAX_CONFIG_BYTES)
    try:
        config = SuricataSensorConfig.model_validate_json(Path(config_path).read_bytes())
        fernet = load_fernet(key_path)
        secret = fernet.decrypt(config.encrypted_secret.encode()).decode("utf-8")
    except (OSError, ValueError, InvalidToken, UnicodeError) as exc:
        raise ValueError("Suricata sensor configuration or credential is invalid") from exc
    if len(secret) < 32:
        raise ValueError("Decrypted sensor credential is invalid")
    return config, secret, fernet


def _private_key_file(key_path):
    path = Path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        return load_fernet(path)
    key = Fernet.generate_key()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(key + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
    if os.name != "nt":
        os.chmod(path, 0o640)
    return Fernet(key)


def pair_sensor(
    *, api_url, sensor_id, asset_id, eve_path, token, config_path=DEFAULT_CONFIG, key_path=DEFAULT_KEY, ca_bundle=None
):
    if not isinstance(token, str) or not 40 <= len(token) <= 100 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("One-time KingsGuard pairing token is malformed")
    api_url = validate_sensor_url(api_url)
    SuricataSensorConfig.model_validate(
        {
            "version": CONFIG_VERSION,
            "api_url": api_url,
            "sensor_id": sensor_id,
            "asset_id": asset_id,
            "eve_path": str(Path(eve_path)),
            "encrypted_secret": "A" * 100,
            "ca_bundle": str(ca_bundle) if ca_bundle else None,
        }
    )
    _regular_file(eve_path, 2**63 - 1)
    if Path(config_path).exists() or Path(config_path).is_symlink():
        raise ValueError(
            "Sensor is already paired. Remove its configuration and credential only during an approved re-pair."
        )
    Path(config_path).parent.mkdir(parents=True, exist_ok=True)
    key_path = Path(key_path)
    fernet = _private_key_file(key_path)
    client = httpx.Client(
        timeout=20, follow_redirects=False, trust_env=False, verify=str(ca_bundle) if ca_bundle else True
    )
    try:
        response = client.post(
            api_url + "/api/sensors/enroll",
            json={"token": token, "sensor_id": sensor_id, "asset_id": asset_id},
        )
        response.raise_for_status()
        pairing = SensorPairingResponse.model_validate(response.json())
        if pairing.sensor_id != sensor_id or pairing.asset_ids != [asset_id]:
            raise ValueError("Pairing response does not match the requested sensor and authorized asset")
        config = SuricataSensorConfig(
            version=CONFIG_VERSION,
            api_url=api_url,
            sensor_id=sensor_id,
            asset_id=asset_id,
            eve_path=str(Path(eve_path)),
            encrypted_secret=fernet.encrypt(pairing.secret.encode()).decode("ascii"),
            ca_bundle=str(ca_bundle) if ca_bundle else None,
        )
        _atomic_private_write(config_path, config.model_dump_json().encode("utf-8"), 0o640)
        return config
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(
            f"KingsGuard pairing failed with HTTP {exc.response.status_code}; request a fresh token if it expired"
        ) from None
    except httpx.HTTPError:
        raise RuntimeError("KingsGuard pairing failed; verify the HTTPS gateway and certificate") from None
    finally:
        client.close()


def _identity(path):
    info = _regular_file(path, 2**63 - 1)
    return info.st_dev, info.st_ino, info.st_size


def _last_complete_line_offset(path, size):
    if size == 0:
        return 0, False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        stream.seek(max(0, size - MAX_EVE_LINE_BYTES))
        tail = stream.read(MAX_EVE_LINE_BYTES)
    boundary = tail.rfind(b"\n")
    if boundary < 0:
        if size > MAX_EVE_LINE_BYTES:
            return size, True
        return 0, False
    offset = size if boundary == len(tail) - 1 else max(0, size - len(tail) + boundary + 1)
    return offset, False


class SuricataEveFollower:
    """Read complete allowlisted EVE lines and checkpoint only after durable enqueue."""

    def __init__(self, eve_path, state_path, sensor_id, asset_id, spool):
        self.eve_path = Path(eve_path)
        self.state_path = Path(state_path)
        self.sensor_id = sensor_id
        self.asset_id = asset_id
        self.spool = spool

    def _load_state(self):
        try:
            _regular_file(self.state_path, MAX_STATE_BYTES)
        except ValueError:
            if not self.state_path.exists() and not self.state_path.is_symlink():
                return None
            raise
        try:
            state = json.loads(self.state_path.read_bytes())
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise ValueError("Suricata cursor state is corrupt") from exc
        if (
            not isinstance(state, dict)
            or state.get("version") != 1
            or state.get("sensor_id") != self.sensor_id
            or state.get("asset_id") != self.asset_id
            or any(
                isinstance(state.get(name), bool) or not isinstance(state.get(name), int) or state[name] < 0
                for name in ("device", "inode", "offset")
            )
            or not isinstance(state.get("discarding_line", False), bool)
        ):
            raise ValueError("Suricata cursor state does not match the enrolled sensor and asset")
        return state

    def _save_state(self, device, inode, offset, discarding_line=False):
        value = {
            "version": 1,
            "sensor_id": self.sensor_id,
            "asset_id": self.asset_id,
            "device": device,
            "inode": inode,
            "offset": offset,
            "discarding_line": discarding_line,
        }
        _atomic_private_write(self.state_path, json.dumps(value, separators=(",", ":")).encode(), 0o600)

    @staticmethod
    def _read(path, offset, discarding_line=False):
        path = Path(path)
        before = _identity(path)
        device, inode, size = before
        if offset > size:
            offset = 0
        lines = []
        rejected = 0
        consumed = 0
        partial = False
        oversized_pending = discarding_line
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            current = os.fstat(stream.fileno())
            if (current.st_dev, current.st_ino) != (device, inode):
                raise RuntimeError("Suricata EVE file changed while opening it")
            stream.seek(offset)
            while len(lines) + rejected < MAX_LINES_PER_CYCLE and consumed < MAX_READ_BYTES_PER_CYCLE:
                line_start = stream.tell()
                if oversized_pending:
                    remaining_budget = MAX_READ_BYTES_PER_CYCLE - consumed
                    raw = stream.readline(min(64 * 1024, remaining_budget))
                    if not raw:
                        break
                    consumed += len(raw)
                    if raw.endswith(b"\n"):
                        rejected += 1
                        oversized_pending = False
                    continue
                raw = stream.readline(MAX_EVE_LINE_BYTES + 1)
                if not raw:
                    break
                if not raw.endswith(b"\n") and len(raw) <= MAX_EVE_LINE_BYTES:
                    stream.seek(line_start)
                    partial = True
                    break
                if len(raw) > MAX_EVE_LINE_BYTES:
                    consumed += stream.tell() - line_start
                    if raw.endswith(b"\n"):
                        rejected += 1
                    else:
                        oversized_pending = True
                    continue
                try:
                    lines.append(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    rejected += 1
                consumed += len(raw)
            next_offset = stream.tell()
            actual = os.fstat(stream.fileno())
        if (actual.st_dev, actual.st_ino) != (device, inode):
            raise RuntimeError("Suricata EVE file changed during read")
        eof = next_offset >= actual.st_size and not partial and not oversized_pending
        return {
            "device": device,
            "inode": inode,
            "offset": next_offset,
            "lines": lines,
            "rejected": rejected,
            "partial": partial,
            "discarding_line": oversized_pending,
            "eof": eof,
        }

    def _rotated_file(self, device, inode):
        # Only consider siblings with the exact configured EVE basename. Symlinks
        # and non-regular files are rejected by _identity before they are read.
        for candidate in self.eve_path.parent.glob(self.eve_path.name + ".*"):
            try:
                found_device, found_inode, _size = _identity(candidate)
            except ValueError:
                continue
            if found_device == device and found_inode == inode:
                return candidate
        return None

    def cycle(self):
        device, inode, size = _identity(self.eve_path)
        state = self._load_state()
        if state is None:
            offset, discarding_line = _last_complete_line_offset(self.eve_path, size)
            self._save_state(device, inode, offset, discarding_line)
            return {"baseline": True, "records": 0, "events": 0, "unsupported": 0, "rejected": 0, "partial": False}

        rotation_gap = False
        if (state["device"], state["inode"]) != (device, inode):
            rotated = self._rotated_file(state["device"], state["inode"])
            if rotated is not None:
                old = self._read(rotated, state["offset"], state.get("discarding_line", False))
                self._queue_and_checkpoint(old)
                if not old["eof"]:
                    return self._summary(old, draining_rotation=True, rotation_gap=False)
                source = self._read(self.eve_path, 0)
                self._queue_and_checkpoint(source)
                summary = self._summary(source, draining_rotation=False, rotation_gap=False)
                summary["records"] += old.get("records", 0)
                summary["events"] += old.get("events", 0)
                summary["unsupported"] += old.get("unsupported", 0)
                summary["rejected"] += old.get("rejected", 0)
                summary["partial"] = summary["partial"] or old["partial"]
                return summary
            else:
                rotation_gap = True
            source = self._read(self.eve_path, 0)
        else:
            source = self._read(self.eve_path, state["offset"], state.get("discarding_line", False))

        self._queue_and_checkpoint(source)
        return self._summary(source, draining_rotation=False, rotation_gap=rotation_gap)

    def _queue_and_checkpoint(self, source):
        events = []
        unsupported = 0
        rejected = source["rejected"]
        for line in source["lines"]:
            try:
                event = normalize_eve_line(line, sensor_id=self.sensor_id, asset_id=self.asset_id)
            except ValueError:
                rejected += 1
                continue
            if event is None:
                unsupported += 1
                continue
            events.append(event)
        for start in range(0, len(events), MAX_BATCH_EVENTS):
            self.spool.enqueue(events[start : start + MAX_BATCH_EVENTS])
        self._save_state(source["device"], source["inode"], source["offset"], source["discarding_line"])
        source["records"] = len(source["lines"]) + source["rejected"]
        source["events"] = len(events)
        source["unsupported"] = unsupported
        source["rejected"] = rejected

    @staticmethod
    def _summary(source, *, draining_rotation, rotation_gap):
        return {
            "baseline": False,
            "records": source.get("records", 0),
            "events": source.get("events", 0),
            "unsupported": source.get("unsupported", 0),
            "rejected": source.get("rejected", 0),
            "partial": source["partial"],
            "draining_rotation": draining_rotation,
            "rotation_gap": rotation_gap,
        }


def _status_path(state_dir):
    return Path(state_dir) / "sensor-status.json"


def write_status(state_dir, *, follower, spool, last_cycle=None, error=None, delivery_error=None):
    status = {
        "status": "degraded" if error or delivery_error else "running",
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sensor_id": follower.sensor_id,
        "asset_id": follower.asset_id,
        "source": "suricata_eve_json",
        "last_cycle": last_cycle,
        "source_error": type(error).__name__ if error else None,
        "delivery_error": type(delivery_error).__name__ if delivery_error else None,
    }
    try:
        status["outbox"] = spool.stats()
    except (TelemetrySpoolError, OSError) as exc:
        status["outbox"] = None
        status["source_error"] = (
            "TelemetrySpoolCorrupt" if isinstance(exc, TelemetrySpoolCorrupt) else type(exc).__name__
        )
    _atomic_private_write(
        _status_path(follower.state_path.parent), json.dumps(status, separators=(",", ":")).encode(), 0o600
    )


SOURCE_ERROR_PRIORITY = {
    "source_unavailable": 0,
    "cursor_error": 1,
    "source_state_error": 2,
    "outbox_error": 3,
    "rotation_gap": 4,
    "records_rejected": 5,
}
SOURCE_WINDOW_COUNTERS = ("records", "events", "unsupported", "rejected")
SOURCE_WINDOW_MAX_BYTES = 4096


def empty_source_window():
    return {"records": 0, "events": 0, "unsupported": 0, "rejected": 0, "rotation_gap": False}


def load_source_window(path):
    descriptor = None
    try:
        descriptor = os.open(Path(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > SOURCE_WINDOW_MAX_BYTES:
                raise ValueError("source health state is not a bounded regular file")
            raw = stream.read(SOURCE_WINDOW_MAX_BYTES + 1)
            if len(raw) > SOURCE_WINDOW_MAX_BYTES:
                raise ValueError("source health state is too large")
        state = json.loads(raw)
        if (
            not isinstance(state, dict)
            or set(state) != {"version", "window", "error"}
            or state.get("version") != 1
            or not isinstance(state.get("window"), dict)
            or set(state["window"]) != {*SOURCE_WINDOW_COUNTERS, "rotation_gap"}
            or not isinstance(state.get("error"), (str, type(None)))
            or state["error"] is not None
            and state["error"] not in SOURCE_ERROR_PRIORITY
        ):
            raise ValueError("source health state is invalid")
        window = state["window"]
        for key in SOURCE_WINDOW_COUNTERS:
            value = window[key]
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 1_000_000:
                raise ValueError("source health counter is invalid")
        if not isinstance(window["rotation_gap"], bool):
            raise ValueError("source health rotation status is invalid")
        return window, state["error"]
    except FileNotFoundError:
        return empty_source_window(), None
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return empty_source_window(), "source_state_error"
    finally:
        if descriptor is not None:
            os.close(descriptor)


def save_source_window(path, window, error):
    if error is not None and error not in SOURCE_ERROR_PRIORITY:
        raise ValueError("source health error category is invalid")
    value = {"version": 1, "window": window, "error": error}
    _atomic_private_write(Path(path), json.dumps(value, separators=(",", ":"), sort_keys=True).encode(), 0o600)


def accumulate_source_cycle(window, cycle):
    """Aggregate one poll cycle into the bounded next-heartbeat window."""
    if not isinstance(cycle, dict):
        return
    for key in SOURCE_WINDOW_COUNTERS:
        value = cycle.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            value = 0
        window[key] = min(1_000_000, window.get(key, 0) + value)
    window["rotation_gap"] = window.get("rotation_gap", False) or cycle.get("rotation_gap") is True


def source_error_category(source_error=None, delivery_error=None, cycle=None):
    if isinstance(source_error, str) and source_error in SOURCE_ERROR_PRIORITY:
        return source_error
    if isinstance(source_error, TelemetrySpoolError):
        return "outbox_error"
    if isinstance(source_error, (FileNotFoundError, PermissionError)):
        return "source_unavailable"
    if source_error is not None:
        return "cursor_error"
    if delivery_error is not None:
        return "outbox_error"
    if isinstance(cycle, dict) and cycle.get("rotation_gap") is True:
        return "rotation_gap"
    if isinstance(cycle, dict) and isinstance(cycle.get("rejected"), int) and cycle["rejected"] > 0:
        return "records_rejected"
    return None


def merge_source_error(current, incoming):
    if incoming is None:
        return current
    if current is None or SOURCE_ERROR_PRIORITY[incoming] < SOURCE_ERROR_PRIORITY[current]:
        return incoming
    return current


def heartbeat_source_status(window, source_error=None, delivery_error=None):
    """Return bounded source-pipeline health fields without source content or paths."""
    cycle = window if isinstance(window, dict) else {}
    rotation_gap = cycle.get("rotation_gap") is True
    rejected = cycle.get("rejected", 0)
    if isinstance(rejected, bool) or not isinstance(rejected, int) or rejected < 0:
        rejected = 0
    error_code = source_error_category(source_error, delivery_error, cycle)

    return {
        "source_kind": "suricata_eve",
        "source_status": "degraded" if error_code else "healthy",
        "source_records": cycle.get("records", 0),
        "source_events": cycle.get("events", 0),
        "source_unsupported": cycle.get("unsupported", 0),
        "source_rejected": rejected,
        "source_rotation_gap": rotation_gap,
        "source_error": error_code,
    }


def run_service(
    config_path=DEFAULT_CONFIG, key_path=DEFAULT_KEY, state_dir=DEFAULT_STATE_DIR, *, once=False, poll_seconds=1
):
    if sys.platform != "linux":
        raise RuntimeError("The continuous Suricata sensor service is supported on Linux")
    if not 1 <= poll_seconds <= 60:
        raise ValueError("Poll interval must be between one and 60 seconds")
    config, secret, fernet = load_config(config_path, key_path)
    state_dir = Path(state_dir)
    spool = EncryptedEventSpool(
        state_dir / "outbox",
        config.sensor_id,
        config.asset_id,
        protect=fernet.encrypt,
        unprotect=fernet.decrypt,
    )
    follower = SuricataEveFollower(
        config.eve_path,
        state_dir / "eve-cursor.json",
        config.sensor_id,
        config.asset_id,
        spool,
    )
    client = httpx.Client(timeout=20, follow_redirects=False, trust_env=False, verify=config.ca_bundle or True)
    last_heartbeat = 0.0
    source_window_path = state_dir / "source-health-window.json"
    source_window, source_window_error = load_source_window(source_window_path)
    stop = False

    def stop_service(_signum, _frame):
        nonlocal stop
        stop = True

    import signal

    signal.signal(signal.SIGTERM, stop_service)
    signal.signal(signal.SIGINT, stop_service)
    try:
        while not stop:
            last_cycle = None
            source_error = None
            delivery_error = None
            try:
                try:
                    spool.flush(lambda events: send_batch(client, config.api_url, config.sensor_id, secret, events))
                except (OSError, RuntimeError, httpx.HTTPError, ValueError, TelemetrySpoolError) as exc:
                    delivery_error = exc
                last_cycle = follower.cycle()
                if last_cycle.get("baseline"):
                    print("Suricata EVE baseline recorded at the current end of file", flush=True)
                elif last_cycle.get("events") or last_cycle.get("rejected") or last_cycle.get("rotation_gap"):
                    print(json.dumps(last_cycle, separators=(",", ":")), flush=True)
                if delivery_error is None:
                    try:
                        spool.flush(lambda events: send_batch(client, config.api_url, config.sensor_id, secret, events))
                    except (OSError, RuntimeError, httpx.HTTPError, ValueError, TelemetrySpoolError) as exc:
                        delivery_error = exc
            except (OSError, RuntimeError, ValueError, TelemetrySpoolError) as exc:
                source_error = exc
                print(
                    f"Suricata sensor cycle failed ({type(exc).__name__}); source cursor was retained.",
                    file=sys.stderr,
                    flush=True,
                )

            accumulate_source_cycle(source_window, last_cycle)
            source_window_error = merge_source_error(
                source_window_error,
                source_error_category(source_error, delivery_error, last_cycle),
            )
            try:
                save_source_window(source_window_path, source_window, source_window_error)
            except (OSError, RuntimeError, ValueError):
                source_window_error = merge_source_error(source_window_error, "source_state_error")
                print("Suricata source health state could not be saved.", file=sys.stderr, flush=True)

            if time.monotonic() - last_heartbeat >= 60:
                try:
                    send_heartbeat(
                        client,
                        config.api_url,
                        config.sensor_id,
                        secret,
                        outbox={
                            **heartbeat_outbox_status(spool, source_error or delivery_error),
                            **heartbeat_source_status(source_window, source_window_error),
                        },
                    )
                    last_heartbeat = time.monotonic()
                    source_window = empty_source_window()
                    source_window_error = None
                    try:
                        save_source_window(source_window_path, source_window, source_window_error)
                    except (OSError, RuntimeError, ValueError):
                        source_window_error = "source_state_error"
                        print("Suricata source health window could not be reset.", file=sys.stderr, flush=True)
                except (OSError, RuntimeError, httpx.HTTPError, ValueError):
                    pass
            write_status(
                state_dir,
                follower=follower,
                spool=spool,
                last_cycle=last_cycle,
                error=source_error,
                delivery_error=delivery_error,
            )
            if once:
                return 1 if source_error else 0
            time.sleep(poll_seconds)
        return 0
    finally:
        client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="kingsguard-suricata-sensor")
    sub = parser.add_subparsers(dest="command", required=True)
    pair = sub.add_parser("pair", help="Pair this sensor using a one-use dashboard token")
    pair.add_argument("--api-url", required=True)
    pair.add_argument("--sensor-id", required=True)
    pair.add_argument("--asset-id", required=True)
    pair.add_argument("--eve-path", default="/var/log/suricata/eve.json")
    pair.add_argument("--ca-bundle", type=Path)
    pair.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    pair.add_argument("--key-file", type=Path, default=DEFAULT_KEY)
    run = sub.add_parser("run", help="Follow EVE JSON and forward minimized events continuously")
    run.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    run.add_argument("--key-file", type=Path, default=DEFAULT_KEY)
    run.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
    run.add_argument("--poll-seconds", type=int, default=1)
    run.add_argument("--once", action="store_true", help="Run one bounded cycle for diagnostics")
    status = sub.add_parser("status", help="Display local sensor status without secrets or event content")
    status.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
    args = parser.parse_args(argv)

    try:
        if args.command == "pair":
            token = getpass.getpass("One-time KingsGuard pairing token (input is hidden): ")
            config = pair_sensor(
                api_url=args.api_url,
                sensor_id=args.sensor_id,
                asset_id=args.asset_id,
                eve_path=args.eve_path,
                token=token,
                config_path=args.config,
                key_path=args.key_file,
                ca_bundle=args.ca_bundle,
            )
            print(f"Paired Suricata sensor {config.sensor_id} for authorized asset {config.asset_id}.")
            print("The first service start records an end-of-file baseline, then follows new EVE records.")
            return 0
        if args.command == "run":
            return run_service(
                args.config, args.key_file, args.state_dir, once=args.once, poll_seconds=args.poll_seconds
            )
        path = _status_path(args.state_dir)
        _regular_file(path, MAX_STATE_BYTES)
        status_data = json.loads(path.read_text(encoding="utf-8"))
        print(json.dumps(status_data, indent=2))
        return 0
    except (OSError, RuntimeError, ValueError, httpx.HTTPError, TelemetrySpoolError) as exc:
        print(f"KingsGuard Suricata sensor failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Opt-in Windows Event Log forwarder for explicitly enrolled assets."""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from pydantic import ValidationError

from .adapters.windows import CHANNEL_SOURCES, normalize_windows_record
from .adapters.windows_firewall import (
    MAX_FIELDS,
    MAX_LINE_LENGTH,
    normalize_firewall_record,
    validate_fields,
)
from .schemas import SensorPairingResponse
from .telemetry_spool import (
    EncryptedEventSpool,
    TelemetrySpoolCorrupt,
    TelemetrySpoolError,
    TelemetrySpoolFull,
)

MAX_RECORDS = 500
BATCH_SIZE = 100
CHANNELS = tuple(CHANNEL_SOURCES)
if getattr(sys, "frozen", False):
    _bundle_root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    READER_SCRIPT = _bundle_root / "scripts" / "windows_event_reader.ps1"
else:
    READER_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "windows_event_reader.ps1"
FIREWALL_LOG_PATH = (
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "LogFiles" / "Firewall" / "pfirewall.log"
)


def sensor_headers(sensor_id, secret, body, timestamp=None, nonce=None):
    stamp = str(timestamp if timestamp is not None else int(time.time()))
    request_nonce = nonce or str(uuid4())
    message = stamp.encode() + b"." + request_nonce.encode() + b"." + body
    signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Sensor-Id": sensor_id,
        "X-Sensor-Timestamp": stamp,
        "X-Sensor-Nonce": request_nonce,
        "X-Sensor-Signature": signature,
    }


ID_PATTERN = re.compile(r"^[a-zA-Z0-9_.:@-]+$")
SENSOR_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
MAX_FIREWALL_DISCARD_BYTES = 65536


def validate_configuration(
    api_url, sensor_id, asset_id, secret, channels, include_command_line=False, firewall_log=False, ca_bundle=None
):
    parsed = urlparse(api_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be an HTTP(S) origin without embedded credentials")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("API URL must be an origin without a path, query, or fragment")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Non-loopback API URLs require HTTPS")
    if not SENSOR_PATTERN.fullmatch(sensor_id) or len(sensor_id) > 80:
        raise ValueError("Sensor ID contains unsupported characters")
    if not ID_PATTERN.fullmatch(asset_id) or len(asset_id) > 120:
        raise ValueError("Asset ID contains unsupported characters")
    if len(secret) < 32:
        raise ValueError("Sensor signing secret must contain at least 32 characters")
    if ca_bundle is not None and not Path(ca_bundle).is_file():
        raise ValueError("CA bundle must point to an existing PEM file")
    if (
        (not channels and not firewall_log)
        or len(set(channels)) != len(channels)
        or any(channel not in CHANNELS for channel in channels)
    ):
        raise ValueError("Choose one or more supported channels without duplicates")
    if include_command_line:
        return "Process command lines may contain personal or secret data; include them only under an approved policy."
    return None


def tls_context(ca_bundle=None):
    """Keep normal certificate verification and optionally add an organization CA."""
    context = ssl.create_default_context()
    if ca_bundle is not None:
        context.load_verify_locations(cafile=str(ca_bundle))
    return context


def exchange_pairing_token(client, api_url, token, sensor_id, asset_id):
    """Exchange a one-time bootstrap token without logging either credential."""
    if not isinstance(token, str) or not 40 <= len(token) <= 100 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("The one-time KingsGuard pairing token is malformed")
    try:
        response = client.post(
            api_url.rstrip("/") + "/api/sensors/enroll",
            json={"token": token, "sensor_id": sensor_id, "asset_id": asset_id},
        )
    except httpx.HTTPError:
        raise RuntimeError("KingsGuard pairing failed; verify the gateway address and TLS connection") from None
    if response.status_code != 200:
        raise RuntimeError(
            f"KingsGuard pairing failed with HTTP {response.status_code}; request a fresh token if it expired"
        )
    try:
        result = SensorPairingResponse.model_validate(response.json())
    except (ValueError, ValidationError):
        raise RuntimeError("KingsGuard returned an invalid pairing response") from None
    if result.sensor_id != sensor_id or asset_id not in result.asset_ids:
        raise RuntimeError("KingsGuard pairing response does not match the requested sensor and authorized asset")
    return result.secret


def default_state_path(sensor_id):
    runtime_root = os.environ.get("SENTINEL_RUNTIME_DATA_DIR")
    local = os.environ.get("LOCALAPPDATA")
    if runtime_root:
        root = Path(runtime_root)
    elif local:
        root = Path(local) / "KingsGuard"
    elif os.name == "nt":
        root = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KingsGuard"
    else:
        root = Path.home() / ".local" / "share" / "KingsGuard"
    return root / f"windows-sensor-{sensor_id}.json"


def default_credential_path(sensor_id):
    return default_state_path(sensor_id).with_suffix(".credential")


def protect_sensor_credential(value):
    if os.name != "nt":
        raise RuntimeError("Persistent remote sensor credentials require Windows DPAPI")
    try:
        import win32crypt

        return win32crypt.CryptProtectData(value, "KingsGuard remote sensor credential", None, None, None, 0x1)
    except Exception as exc:
        raise RuntimeError("Windows DPAPI could not protect the sensor credential") from exc


def unprotect_sensor_credential(value):
    if os.name != "nt":
        raise RuntimeError("Persistent remote sensor credentials require Windows DPAPI")
    try:
        import win32crypt

        _description, plaintext = win32crypt.CryptUnprotectData(value, None, None, None, 0x1)
        return plaintext
    except Exception as exc:
        raise RuntimeError("Windows DPAPI could not authenticate the sensor credential") from exc


def save_sensor_credential(path, sensor_id, asset_id, secret):
    if len(secret) < 32:
        raise ValueError("Sensor signing secret is invalid")
    plaintext = json.dumps(
        {"version": 1, "sensor_id": sensor_id, "asset_id": asset_id, "secret": secret},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    protected = protect_sensor_credential(plaintext)
    encoded = base64.b64encode(protected)
    if len(encoded) > 8192:
        raise ValueError("Protected sensor credential exceeds its size limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        if path.is_symlink() or temporary.is_symlink():
            raise RuntimeError("Sensor credential path must not be a symbolic link")
        temporary.write_bytes(encoded)
        if os.name != "nt":
            os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def load_sensor_credential(path, sensor_id, asset_id):
    try:
        info = path.lstat()
        reparse = bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
        if path.is_symlink() or reparse or info.st_size > 8192 or not info.st_size:
            raise RuntimeError("Sensor credential file is invalid")
        encoded = path.read_bytes()
        protected = base64.b64decode(encoded, validate=True)
        payload = json.loads(unprotect_sensor_credential(protected))
    except FileNotFoundError:
        raise
    except (OSError, ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise RuntimeError("Sensor credential file could not be authenticated") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"version", "sensor_id", "asset_id", "secret"}
        or payload.get("version") != 1
        or payload.get("sensor_id") != sensor_id
        or payload.get("asset_id") != asset_id
        or not isinstance(payload.get("secret"), str)
        or len(payload["secret"]) < 32
    ):
        raise RuntimeError("Sensor credential belongs to a different sensor or asset")
    return payload["secret"]


def reader_environment():
    """Return the Windows event-reader environment without sensor credentials."""
    environment = os.environ.copy()
    environment.pop("SENTINEL_SENSOR_SECRET", None)
    environment.pop("SENTINEL_SENSOR_ENROLLMENT_TOKEN", None)
    return environment


def load_state(path, sensor_id, asset_id):
    if not path.exists():
        return {"version": 1, "sensor_id": sensor_id, "asset_id": asset_id, "record_ids": {}, "firewall_log": None}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("Sensor cursor file is unreadable; preserve it and investigate before restarting") from exc
    if not isinstance(state, dict):
        raise RuntimeError("Sensor cursor file must contain a JSON object")
    if state.get("version") != 1 or state.get("sensor_id") != sensor_id or state.get("asset_id") != asset_id:
        raise RuntimeError("Cursor file belongs to a different sensor or asset")
    if not isinstance(state.get("record_ids"), dict) or any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in state["record_ids"].values()
    ):
        raise RuntimeError("Sensor cursor file has an invalid record ID")
    state.setdefault("firewall_log", None)
    firewall_cursor = state["firewall_log"]
    if firewall_cursor is not None:
        if not isinstance(firewall_cursor, dict):
            raise RuntimeError("Sensor cursor file has an invalid firewall cursor")
        for key in ("device", "inode", "offset"):
            value = firewall_cursor.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise RuntimeError("Sensor cursor file has an invalid firewall cursor")
        fields = firewall_cursor.get("fields")
        time_format = firewall_cursor.get("time_format")
        if not isinstance(fields, list) or len(fields) > MAX_FIELDS:
            raise RuntimeError("Sensor cursor file has invalid firewall metadata")
        if time_format not in {None, "Local", "UTC"}:
            raise RuntimeError("Sensor cursor file has invalid firewall metadata")
        anchor = firewall_cursor.get("anchor")
        if anchor is not None and (not isinstance(anchor, str) or not re.fullmatch(r"[a-f0-9]{64}", anchor)):
            raise RuntimeError("Sensor cursor file has an invalid firewall anchor")
        if fields:
            try:
                validate_fields(fields)
            except ValueError as exc:
                raise RuntimeError("Sensor cursor file has invalid firewall metadata") from exc
    return state


def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
    os.replace(temporary, path)


def read_windows_records(channel, after_record_id, since_minutes, include_command_line=False):
    if os.name != "nt":
        raise RuntimeError("The Windows Event Log sensor can only run on Windows")
    executable = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    if not executable:
        raise RuntimeError("PowerShell was not found")
    reader = READER_SCRIPT.read_text(encoding="utf-8")
    environment = reader_environment()
    environment.update(
        {
            "KG_EVENT_CHANNEL": channel,
            "KG_AFTER_RECORD_ID": str(after_record_id),
            "KG_SINCE_MINUTES": str(since_minutes),
            "KG_MAX_EVENTS": str(MAX_RECORDS),
            "KG_INCLUDE_COMMAND_LINE": "true" if include_command_line else "false",
        }
    )
    result = subprocess.run(
        [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", reader],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
        env=environment,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("Windows Event Log read failed; verify channel name and read permission")
    try:
        response = json.loads(result.stdout)
        records = response["records"]
        high_watermark = int(response["high_watermark"])
        truncated = bool(response["truncated"])
        record_id_reset = bool(response["record_id_reset"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("Windows Event Log reader returned an invalid response") from exc
    if not isinstance(records, list):
        raise RuntimeError("Windows Event Log reader returned an invalid record list")
    return records, high_watermark, truncated, record_id_reset


def _verify_open_firewall_file(path, stream, expected_identity):
    try:
        opened = os.fstat(stream.fileno())
        current = path.lstat()
    except OSError as exc:
        raise RuntimeError("Windows Firewall log changed while opening") from exc
    if (
        not stat.S_ISREG(opened.st_mode)
        or stat.S_ISLNK(current.st_mode)
        or (int(opened.st_dev), int(opened.st_ino)) != expected_identity
        or (int(current.st_dev), int(current.st_ino)) != expected_identity
    ):
        raise RuntimeError("Windows Firewall log changed while opening")


def _firewall_metadata(path, expected_identity):
    fields = []
    time_format = None
    bytes_read = 0
    with path.open("rb") as stream:
        _verify_open_firewall_file(path, stream, expected_identity)
        while bytes_read <= 65536:
            raw = stream.readline(MAX_LINE_LENGTH + 2)
            if not raw:
                break
            bytes_read += len(raw)
            if len(raw) > MAX_LINE_LENGTH + 1 and not raw.endswith(b"\n"):
                raise RuntimeError("Windows Firewall log header exceeded the safe line limit")
            line = raw.decode("ascii", errors="replace").strip()
            if line.startswith("#Fields:"):
                try:
                    fields = validate_fields(line[len("#Fields:") :].strip().split())
                except ValueError as exc:
                    raise RuntimeError("Windows Firewall log has an unsupported #Fields header") from exc
            elif line.startswith("#Time Format:"):
                time_format = line[len("#Time Format:") :].strip()
                if time_format not in {"Local", "UTC"}:
                    raise RuntimeError("Windows Firewall log must declare Local or UTC time")
            elif line and not line.startswith("#"):
                break
    if path.stat().st_size and (not fields or not time_format):
        raise RuntimeError("Windows Firewall log is missing supported timestamp or field headers")
    return fields, time_format


def _initial_firewall_offset(path, size, expected_identity):
    if size == 0:
        return 0
    with path.open("rb") as stream:
        _verify_open_firewall_file(path, stream, expected_identity)
        stream.seek(size - 1)
        if stream.read(1) == b"\n":
            return size
        start = max(0, size - MAX_FIREWALL_DISCARD_BYTES)
        stream.seek(start)
        tail = stream.read(size - start)
    boundary = tail.rfind(b"\n")
    return start + boundary + 1 if boundary >= 0 else size


def _firewall_anchor(path, offset, expected_identity):
    start = max(0, offset - 64)
    with path.open("rb") as stream:
        _verify_open_firewall_file(path, stream, expected_identity)
        stream.seek(start)
        return hashlib.sha256(stream.read(offset - start)).hexdigest()


def _read_complete_firewall_line(stream):
    start = stream.tell()
    raw = stream.readline(MAX_LINE_LENGTH + 2)
    if not raw:
        return None
    if raw.endswith(b"\n"):
        return raw if len(raw) <= MAX_LINE_LENGTH + 1 else b""
    if len(raw) <= MAX_LINE_LENGTH + 1:
        stream.seek(start)
        return None
    discarded = len(raw)
    while discarded <= MAX_FIREWALL_DISCARD_BYTES:
        chunk = stream.readline(MAX_LINE_LENGTH + 2)
        if not chunk:
            stream.seek(start)
            return None
        discarded += len(chunk)
        if chunk.endswith(b"\n"):
            return b""
    stream.seek(start)
    raise RuntimeError("Windows Firewall log contains a line beyond the safe discard limit")


def read_windows_firewall_log(cursor=None, asset_id=""):
    """Read new complete records from the single standard Windows Firewall log."""
    path = FIREWALL_LOG_PATH
    try:
        file_stat = path.lstat()
    except OSError as exc:
        raise RuntimeError("Windows Firewall log is unavailable; enable logging separately, then retry") from exc
    if stat.S_ISLNK(file_stat.st_mode) or not stat.S_ISREG(file_stat.st_mode):
        raise RuntimeError("Windows Firewall log must be a regular file, not a link or device")

    identity = (int(file_stat.st_dev), int(file_stat.st_ino))
    size = int(file_stat.st_size)
    first_run = cursor is None
    reset = bool(
        cursor
        and (
            (cursor["device"], cursor["inode"]) != identity
            or size < cursor["offset"]
            or cursor.get("anchor")
            and _firewall_anchor(path, cursor["offset"], identity) != cursor["anchor"]
        )
    )
    if first_run or reset:
        fields, time_format = _firewall_metadata(path, identity)
        offset = _initial_firewall_offset(path, size, identity) if first_run else 0
    else:
        fields, time_format = cursor["fields"], cursor["time_format"]
        offset = cursor["offset"]

    next_cursor = {
        "device": identity[0],
        "inode": identity[1],
        "offset": offset,
        "fields": fields,
        "time_format": time_format,
        "anchor": _firewall_anchor(path, offset, identity),
    }
    if first_run:
        return [], next_cursor, {"lines": 0, "truncated": False, "reset": False, "baseline": True}

    events = []
    lines_read = 0
    with path.open("rb") as stream:
        _verify_open_firewall_file(path, stream, identity)
        stream.seek(offset)
        while lines_read < MAX_RECORDS:
            line_start = stream.tell()
            raw = _read_complete_firewall_line(stream)
            if raw is None:
                break
            lines_read += 1
            if raw:
                line = raw.decode("utf-8", errors="replace").strip()
                if line.startswith("#Fields:"):
                    try:
                        fields = validate_fields(line[len("#Fields:") :].split())
                    except ValueError as exc:
                        raise RuntimeError("Windows Firewall log has an unsupported #Fields header") from exc
                elif line.startswith("#Time Format:"):
                    time_format = line[len("#Time Format:") :].strip()
                    if time_format not in {"Local", "UTC"}:
                        raise RuntimeError("Windows Firewall log must declare Local or UTC time")
                elif line and not line.startswith("#"):
                    if not fields or not time_format:
                        raise RuntimeError("Windows Firewall log data appeared before a supported header")
                    event = normalize_firewall_record(
                        line,
                        fields,
                        time_format,
                        asset_id,
                        f"{identity[0]}:{identity[1]}",
                        line_start,
                    )
                    if event:
                        events.append(event)
            next_cursor["offset"] = stream.tell()
            next_cursor["fields"] = fields
            next_cursor["time_format"] = time_format
        bytes_processed = stream.tell()
    latest_size = path.stat().st_size
    truncated = lines_read >= MAX_RECORDS and bytes_processed < latest_size
    partial_pending = bytes_processed < latest_size and not truncated
    next_cursor["anchor"] = _firewall_anchor(path, next_cursor["offset"], identity)
    return (
        events,
        next_cursor,
        {
            "lines": lines_read,
            "truncated": truncated,
            "partial_pending": partial_pending,
            "reset": reset,
            "baseline": False,
        },
    )


def send_batch(client, api_url, sensor_id, secret, events):
    body = json.dumps({"events": events}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = client.post(
        api_url.rstrip("/") + "/api/events", content=body, headers=sensor_headers(sensor_id, secret, body)
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict) or result.get("status") != "queued":
        raise RuntimeError("KingsGuard did not confirm that the signed event batch was queued")
    accepted = result.get("accepted")
    duplicates = result.get("duplicates")
    if (
        isinstance(accepted, bool)
        or not isinstance(accepted, int)
        or isinstance(duplicates, bool)
        or not isinstance(duplicates, int)
        or accepted < 0
        or duplicates < 0
        or accepted + duplicates != len(events)
    ):
        raise RuntimeError("KingsGuard did not acknowledge every event in the signed batch")
    return result


def send_heartbeat(client, api_url, sensor_id, secret, outbox=None):
    body = b"{}" if outbox is None else json.dumps(outbox, separators=(",", ":"), sort_keys=True).encode("utf-8")
    response = client.post(
        api_url.rstrip("/") + "/api/sensors/heartbeat",
        content=body,
        headers=sensor_headers(sensor_id, secret, body),
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict) or result.get("status") != "ok" or result.get("sensor_id") != sensor_id:
        raise RuntimeError("KingsGuard did not confirm the signed sensor heartbeat")


def heartbeat_outbox_status(spool, error=None):
    error_code = (
        "spool_full"
        if isinstance(error, TelemetrySpoolFull)
        else "spool_corrupt"
        if isinstance(error, TelemetrySpoolCorrupt)
        else "spool_error"
        if isinstance(error, TelemetrySpoolError)
        else None
    )
    status = {
        "outbox_events": None,
        "outbox_bytes": None,
        "outbox_capacity_bytes": None,
        "outbox_batches": None,
        "outbox_error": error_code,
    }
    try:
        stats = spool.stats()
        status.update(
            {
                "outbox_events": stats["events"],
                "outbox_bytes": stats["bytes"],
                "outbox_capacity_bytes": stats["capacity_bytes"],
                "outbox_batches": stats["batches"],
            }
        )
    except TelemetrySpoolCorrupt:
        status["outbox_error"] = "spool_corrupt"
    except (TelemetrySpoolError, OSError):
        status["outbox_error"] = "spool_error"
    return status


def emit_service_status(spool, *, result=None, error=None, phase=None):
    """Write only bounded, non-event collector health fields for the Windows service."""
    if not os.environ.get("SENTINEL_SENSOR_SERVICE_STATUS"):
        return
    payload = {
        "status": "running",
        "last_send_error": None,
        "outbox_error": None,
    }
    if isinstance(phase, str) and phase in {
        "entrypoint", "initializing", "heartbeat_pending", "collecting", "retry_wait", "running"
    }:
        payload["phase"] = phase
    try:
        queue = spool.stats()
        payload.update(
            {
                "outbox_events": queue["events"],
                "outbox_bytes": queue["bytes"],
                "outbox_capacity_bytes": queue["capacity_bytes"],
                "outbox_batches": queue["batches"],
            }
        )
    except (TelemetrySpoolError, OSError) as exc:
        payload["outbox_error"] = "spool_corrupt" if isinstance(exc, TelemetrySpoolCorrupt) else "spool_error"
    if result is not None:
        payload["last_send_error"] = result.get("delivery_error")
    if error is not None:
        if isinstance(error, TelemetrySpoolFull):
            payload["outbox_error"] = "spool_full"
        elif isinstance(error, TelemetrySpoolCorrupt):
            payload["outbox_error"] = "spool_corrupt"
        elif isinstance(error, TelemetrySpoolError):
            payload["outbox_error"] = "spool_error"
        elif isinstance(error, httpx.HTTPError):
            payload["last_send_error"] = type(error).__name__.lower()
    print(json.dumps(payload, separators=(",", ":")), flush=True)


def collect_once(
    client,
    api_url,
    sensor_id,
    asset_id,
    secret,
    channels,
    state_path,
    since_minutes,
    include_command_line,
    include_firewall_log=False,
    spool=None,
):
    state = load_state(state_path, sensor_id, asset_id)
    totals = {
        "read": 0,
        "sent": 0,
        "channels": {},
        "queued_events": 0,
        "queued_bytes": 0,
        "queued_batches": 0,
        "newly_queued_events": 0,
        "delivery_error": None,
    }

    def submit(events):
        if spool is not None:
            spool.enqueue(events)
            totals["newly_queued_events"] += len(events)
            return 0
        result = send_batch(client, api_url, sensor_id, secret, events)
        return int(result["accepted"]) + int(result["duplicates"])

    def send_queued():
        return spool.flush(lambda events: send_batch(client, api_url, sensor_id, secret, events))

    can_send_queued = True
    if spool is not None and spool.stats()["batches"]:
        try:
            delivered = send_queued()
            totals["sent"] += delivered["acknowledged_events"]
        except TelemetrySpoolCorrupt:
            raise
        except (OSError, RuntimeError, httpx.HTTPError, ValueError) as exc:
            can_send_queued = False
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            totals["delivery_error"] = f"http_{status_code}" if status_code else type(exc).__name__.lower()

    for channel in channels:
        cursor = state["record_ids"].get(channel, 0)
        sent_before = totals["sent"]
        queued_before = totals["newly_queued_events"]
        records, high_watermark, truncated, record_id_reset = read_windows_records(
            channel, cursor, since_minutes, include_command_line
        )
        records.sort(key=lambda record: int(record["record_id"]))
        events = [
            normalized
            for record in records
            if (normalized := normalize_windows_record(record, asset_id, include_command_line)) is not None
        ]
        for start in range(0, len(events), BATCH_SIZE):
            totals["sent"] += submit(events[start : start + BATCH_SIZE])
        state["record_ids"][channel] = high_watermark if record_id_reset else max(cursor, high_watermark)
        save_state(state_path, state)
        totals["read"] += len(records)
        totals["channels"][channel] = {
            "records": len(records),
            "normalized": len(events),
            "sent": totals["sent"] - sent_before,
            "queued": totals["newly_queued_events"] - queued_before,
            "truncated": truncated,
            "record_id_reset": record_id_reset,
        }
    if include_firewall_log:
        events, firewall_cursor, firewall_summary = read_windows_firewall_log(state["firewall_log"], asset_id)
        sent_before = totals["sent"]
        queued_before = totals["newly_queued_events"]
        for start in range(0, len(events), BATCH_SIZE):
            totals["sent"] += submit(events[start : start + BATCH_SIZE])
        state["firewall_log"] = firewall_cursor
        save_state(state_path, state)
        totals["read"] += firewall_summary["lines"]
        totals["firewall_log"] = {
            "records": firewall_summary["lines"],
            "normalized": len(events),
            "sent": totals["sent"] - sent_before,
            "queued": totals["newly_queued_events"] - queued_before,
            "truncated": firewall_summary["truncated"],
            "cursor_reset": firewall_summary["reset"],
            "baseline": firewall_summary["baseline"],
            "partial_pending": firewall_summary.get("partial_pending", False),
        }
    if spool is not None and can_send_queued and spool.stats()["batches"]:
        try:
            delivered = send_queued()
            totals["sent"] += delivered["acknowledged_events"]
        except TelemetrySpoolCorrupt:
            raise
        except (OSError, RuntimeError, httpx.HTTPError, ValueError) as exc:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
            totals["delivery_error"] = f"http_{status_code}" if status_code else type(exc).__name__.lower()
    if spool is not None:
        queue = spool.stats()
        totals["queued_events"] = queue["events"]
        totals["queued_bytes"] = queue["bytes"]
        totals["queued_batches"] = queue["batches"]
    return totals


def _watch_parent_pipe(stop_event):
    try:
        sys.stdin.buffer.read(1)
    except (OSError, ValueError):
        pass
    stop_event.set()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Forward selected local Windows security telemetry to KingsGuard.")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--sensor-id", required=True)
    parser.add_argument(
        "--asset-id", required=True, help="Authorized KingsGuard asset ID; never inferred from the machine name"
    )
    parser.add_argument("--channel", action="append", choices=CHANNELS, default=[])
    parser.add_argument("--poll-seconds", type=int, default=10)
    parser.add_argument("--since-minutes", type=int, default=5)
    parser.add_argument("--state-file", type=Path)
    parser.add_argument(
        "--credential-file", type=Path, help="Windows DPAPI-protected sensor credential file for this Windows identity"
    )
    parser.add_argument("--spool-dir", type=Path, help="Private directory for the DPAPI-encrypted event outbox")
    parser.add_argument(
        "--ca-bundle",
        type=Path,
        help="Additional PEM CA certificates for a private KingsGuard gateway; TLS verification remains enabled",
    )
    parser.add_argument("--include-command-line", action="store_true")
    parser.add_argument("--stop-on-stdin-close", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--include-firewall-log",
        action="store_true",
        help="Read the existing standard Windows Firewall log; this does not enable or change firewall logging",
    )
    parser.add_argument("--once", action="store_true", help="Read one bounded cycle and exit")
    args = parser.parse_args(argv)
    if not args.channel and not args.include_firewall_log:
        parser.error("select at least one --channel or --include-firewall-log")
    if args.include_firewall_log and os.name != "nt":
        parser.error("--include-firewall-log is available only on Windows")
    if not 5 <= args.poll_seconds <= 300:
        parser.error("--poll-seconds must be between 5 and 300")
    if not 1 <= args.since_minutes <= 60:
        parser.error("--since-minutes must be between 1 and 60")
    # Pop both credentials before any subprocess is created. Pairing secrets are
    # read only from the process environment, never accepted as CLI arguments.
    secret = os.environ.pop("SENTINEL_SENSOR_SECRET", "")
    pairing_token = os.environ.pop("SENTINEL_SENSOR_ENROLLMENT_TOKEN", "")
    if secret and pairing_token:
        parser.error("set only one of SENTINEL_SENSOR_SECRET or SENTINEL_SENSOR_ENROLLMENT_TOKEN")
    state_path = args.state_file or default_state_path(args.sensor_id)
    credential_path = args.credential_file
    if pairing_token and os.name != "nt":
        parser.error("remote sensor pairing requires a Windows endpoint with DPAPI available")
    if not secret and not pairing_token:
        credential_path = credential_path or default_credential_path(args.sensor_id)
        try:
            secret = load_sensor_credential(credential_path, args.sensor_id, args.asset_id)
        except FileNotFoundError:
            parser.error("set a one-time pairing token or configure this sensor credential first")
        except (OSError, RuntimeError, ValueError) as exc:
            parser.error(str(exc))
    elif pairing_token:
        credential_path = credential_path or default_credential_path(args.sensor_id)
    validate_configuration(
        args.api_url,
        args.sensor_id,
        args.asset_id,
        secret or ("p" * 40),
        args.channel,
        args.include_command_line,
        args.include_firewall_log,
        args.ca_bundle,
    )
    try:
        verify_tls = tls_context(args.ca_bundle)
    except (OSError, ssl.SSLError):
        parser.error("--ca-bundle must contain valid PEM CA certificates")
    client = httpx.Client(timeout=20, follow_redirects=False, trust_env=False, verify=verify_tls)
    if pairing_token:
        try:
            secret = exchange_pairing_token(client, args.api_url, pairing_token, args.sensor_id, args.asset_id)
            save_sensor_credential(credential_path, args.sensor_id, args.asset_id, secret)
        except (OSError, RuntimeError, ValueError) as exc:
            client.close()
            parser.error(str(exc))
    warning = validate_configuration(
        args.api_url,
        args.sensor_id,
        args.asset_id,
        secret,
        args.channel,
        args.include_command_line,
        args.include_firewall_log,
        args.ca_bundle,
    )
    if warning:
        print(f"Privacy notice: {warning}", file=sys.stderr)
    spool_dir = args.spool_dir or state_path.with_name(state_path.name + ".spool")
    spool = EncryptedEventSpool(spool_dir, args.sensor_id, args.asset_id)
    sources = [*args.channel, *(["Windows Firewall log"] if args.include_firewall_log else [])]
    print(f"KingsGuard sensor started for asset {args.asset_id}; sources: {', '.join(sources)}")
    emit_service_status(spool, phase="initializing")
    failed_once = False
    last_heartbeat = None
    last_outbox_error = None
    stop_event = threading.Event()
    if args.stop_on_stdin_close:
        threading.Thread(target=_watch_parent_pipe, args=(stop_event,), daemon=True).start()
    try:
        while not stop_event.is_set():
            cycle_ok = False
            heartbeat_attempted = False
            try:
                if last_heartbeat is None or time.monotonic() - last_heartbeat >= 60:
                    heartbeat_attempted = True
                    last_heartbeat = time.monotonic()
                    emit_service_status(spool, phase="heartbeat_pending")
                    send_heartbeat(
                        client,
                        args.api_url,
                        args.sensor_id,
                        secret,
                        outbox=heartbeat_outbox_status(spool, last_outbox_error),
                    )
                    emit_service_status(spool, phase="collecting")
                result = collect_once(
                    client,
                    args.api_url,
                    args.sensor_id,
                    args.asset_id,
                    secret,
                    args.channel,
                    state_path,
                    args.since_minutes,
                    args.include_command_line,
                    args.include_firewall_log,
                    spool,
                )
                last_outbox_error = None
                cycle_ok = True
                for channel, summary in result["channels"].items():
                    cap = "; record page cap reached, more records may remain" if summary["truncated"] else ""
                    if summary["record_id_reset"]:
                        cap += "; event log reset detected and bounded lookback applied"
                    delivery = (
                        f"durably queued {summary['queued']}" if spool is not None else f"forwarded {summary['sent']}"
                    )
                    print(f"{channel}: read {summary['records']}, normalized {summary['normalized']}, {delivery}{cap}")
                queued = (
                    f"; encrypted outbox {result['queued_events']} events in {result['queued_bytes']} bytes"
                    if result["queued_events"]
                    else "; encrypted outbox empty"
                )
                delivery = f"; delivery retry pending ({result['delivery_error']})" if result["delivery_error"] else ""
                print(
                    f"Delivery: acknowledged {result['sent']} events this cycle. "
                    f"Outbox: {result['queued_batches']} batches{queued}{delivery}"
                )
                if "firewall_log" in result:
                    summary = result["firewall_log"]
                    details = "; initial baseline set to current end of file" if summary["baseline"] else ""
                    if summary["truncated"]:
                        details += "; record page cap reached"
                    if summary["partial_pending"]:
                        details += "; partial record pending"
                    if summary["cursor_reset"]:
                        details += "; file rotation or truncation detected"
                    delivery = (
                        f"durably queued {summary['queued']}" if spool is not None else f"forwarded {summary['sent']}"
                    )
                    print(
                        f"Windows Firewall log: read {summary['records']}, normalized {summary['normalized']}, "
                        f"{delivery}{details}"
                    )
                emit_service_status(spool, result=result, phase="running")
            except (OSError, RuntimeError, httpx.HTTPError, ValueError) as exc:
                if isinstance(exc, TelemetrySpoolFull):
                    last_outbox_error = exc
                elif isinstance(exc, TelemetrySpoolCorrupt):
                    last_outbox_error = exc
                elif isinstance(exc, TelemetrySpoolError):
                    last_outbox_error = exc
                emit_service_status(spool, error=exc, phase="retry_wait")
                if not heartbeat_attempted and (
                    last_heartbeat is None or time.monotonic() - last_heartbeat >= 60
                ):
                    heartbeat_attempted = True
                    last_heartbeat = time.monotonic()
                    try:
                        send_heartbeat(
                            client,
                            args.api_url,
                            args.sensor_id,
                            secret,
                            outbox=heartbeat_outbox_status(spool, last_outbox_error),
                        )
                    except (OSError, RuntimeError, httpx.HTTPError, ValueError):
                        pass
                    else:
                        last_heartbeat = time.monotonic()
                print(
                    f"Sensor cycle failed; unqueued records will be retried from source cursors ({type(exc).__name__}).",
                    file=sys.stderr,
                )
            if args.once:
                failed_once = not cycle_ok
                break
            if stop_event.wait(args.poll_seconds):
                break
    except KeyboardInterrupt:
        print("KingsGuard sensor stopped.")
    finally:
        client.close()
    return 1 if failed_once else 0


if __name__ == "__main__":
    raise SystemExit(main())

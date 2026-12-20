"""Narrow Windows service host for the existing signed, typed sensor programs."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .local_sensor import ALLOWED_CHANNELS
from .network_sensor import PKTMON_INTERFACE

SERVICE_NAME = "KingsGuardSensorService"
SERVICE_DISPLAY_NAME = "KingsGuard Windows Sensor Service"
SERVICE_DESCRIPTION = "Runs only explicitly authorized KingsGuard Windows event and passive packet metadata collectors."
SERVICE_CONFIG_VERSION = 1
SENSOR_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")
ASSET_PATTERN = re.compile(r"^[a-zA-Z0-9_.:@-]{1,120}$")
POLL_SECONDS = 2
RETRY_SECONDS = 10
MAX_CONFIG_BYTES = 16_384
COLLECTOR_COUNTERS = (
    "packets_seen",
    "events_forwarded",
    "events_coalesced",
    "dropped",
    "frames_dropped",
    "events_queued",
    "events_dropped",
    "events_pending_at_stop",
    "send_attempts",
    "send_failures",
    "driver_missed",
    "reader_queue_depth",
    "reader_queue_high_water",
    "reader_queue_capacity",
    "callback_samples",
    "callback_max_us",
    "outbox_events",
    "outbox_bytes",
    "outbox_capacity_bytes",
    "outbox_batches",
)
OUTBOX_ERRORS = {"spool_full", "spool_corrupt", "spool_error"}


class SensorServiceConfig(BaseModel):
    """Only values needed to launch a built-in collector; never accepts a command or executable path."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(ge=1, le=SERVICE_CONFIG_VERSION)
    generation: int = Field(ge=1, le=2**63 - 1)
    mode: str
    api_url: str
    sensor_id: str
    asset_id: str
    protected_secret: str = Field(min_length=32, max_length=4096, repr=False)
    channels: list[str] = Field(max_length=len(ALLOWED_CHANNELS))
    include_firewall_log: bool
    interface_id: str | None = None

    @field_validator("mode")
    @classmethod
    def mode_is_allowlisted(cls, value):
        if value not in {"events", "network"}:
            raise ValueError("Unsupported sensor service mode")
        return value

    @field_validator("api_url")
    @classmethod
    def local_api_only(cls, value):
        parsed = urlparse(value)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port is None
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Sensor service can send telemetry only to its local loopback API")
        return value

    @field_validator("sensor_id")
    @classmethod
    def sensor_id_is_valid(cls, value):
        if not SENSOR_PATTERN.fullmatch(value):
            raise ValueError("Sensor ID contains unsupported characters")
        return value

    @field_validator("asset_id")
    @classmethod
    def asset_id_is_valid(cls, value):
        if not ASSET_PATTERN.fullmatch(value):
            raise ValueError("Asset ID contains unsupported characters")
        return value

    @field_validator("protected_secret")
    @classmethod
    def protected_secret_is_bounded_base64(cls, value):
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError("Protected sensor secret is malformed") from exc
        if len(decoded) < 32 or len(decoded) > 2048:
            raise ValueError("Protected sensor secret has an invalid size")
        return value

    @model_validator(mode="after")
    def validate_sensor_mode(self):
        if len(set(self.channels)) != len(self.channels) or any(
            channel not in ALLOWED_CHANNELS for channel in self.channels
        ):
            raise ValueError("Sensor service channel list is not allowlisted")
        if self.mode == "events":
            if not self.channels and not self.include_firewall_log:
                raise ValueError("Event collection needs at least one approved source")
            if self.interface_id is not None:
                raise ValueError("Event collection does not accept a network interface")
        elif self.mode == "network":
            if self.channels or self.include_firewall_log or self.interface_id != PKTMON_INTERFACE["id"]:
                raise ValueError("Packet collection is restricted to the built-in local-adapters source")
        return self


def protect_sensor_secret(secret):
    """Protect the HMAC key for machine service use; callers must ACL the containing config file."""
    if os.name != "nt":
        raise RuntimeError("Windows sensor service secrets can be protected only on Windows")
    if not isinstance(secret, str) or len(secret) < 32:
        raise ValueError("Sensor signing secret is invalid")
    import win32crypt

    # CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN.
    protected = win32crypt.CryptProtectData(secret.encode("utf-8"), "KingsGuard sensor", None, None, None, 0x5)
    return base64.b64encode(protected).decode("ascii")


def unprotect_sensor_secret(protected_secret):
    if os.name != "nt":
        raise RuntimeError("Windows sensor service secrets can be unprotected only on Windows")
    import pywintypes
    import win32crypt

    try:
        blob = base64.b64decode(protected_secret, validate=True)
        _description, plaintext = win32crypt.CryptUnprotectData(blob, None, None, None, 0x1)
        secret = plaintext.decode("utf-8")
    except (ValueError, UnicodeError, OSError, pywintypes.error) as exc:
        raise ValueError("Sensor service could not decrypt its configuration") from exc
    if len(secret) < 32:
        raise ValueError("Sensor service signing key is invalid")
    return secret


def make_service_config(
    *,
    generation,
    mode,
    api_url,
    sensor_id,
    asset_id,
    secret,
    channels=(),
    include_firewall_log=False,
    interface_id=None,
):
    protected = protect_sensor_secret(secret)
    return SensorServiceConfig(
        version=SERVICE_CONFIG_VERSION,
        generation=generation,
        mode=mode,
        api_url=api_url,
        sensor_id=sensor_id,
        asset_id=asset_id,
        protected_secret=protected,
        channels=list(channels),
        include_firewall_log=include_firewall_log,
        interface_id=interface_id,
    )


def write_service_config(path, config):
    """Atomically write a strictly validated config to the installer-ACL'd control directory."""
    path = Path(path)
    if isinstance(config, SensorServiceConfig):
        validated = config
    else:
        validated = SensorServiceConfig.model_validate(config)
    encoded = validated.model_dump_json().encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ValueError("Sensor service configuration exceeds the size limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    _atomic_replace(temporary, path)
    return validated


def clear_service_config(path):
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass


def _atomic_replace(source, destination):
    for attempt in range(10):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.02)


def read_service_config(path):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if path.is_symlink() or not path.is_file() or info.st_size > MAX_CONFIG_BYTES:
        raise ValueError("Sensor service configuration file is not a bounded regular file")
    try:
        raw = path.read_text(encoding="utf-8")
        return SensorServiceConfig.model_validate_json(raw)
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("Sensor service configuration is invalid") from exc


def service_paths(config_path=None, status_path=None):
    program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    root = program_data / "KingsGuard"
    return (
        Path(config_path) if config_path else root / "control" / "sensor-service.json",
        Path(status_path) if status_path else root / "status" / "sensor-service-status.json",
        root / "state",
    )


def _service_command(config, status):
    executable = Path(sys.executable).resolve()
    return f'"{executable}" --sensor-service --config "{Path(config).resolve()}" --status "{Path(status).resolve()}"'


def _current_user_sid():
    import win32api
    import win32con
    import win32security

    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    return win32security.GetTokenInformation(token, win32security.TokenUser)[0]


def _directory_acl(user_sid, *, operator_write):
    import ntsecuritycon
    import win32security

    local_system = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
    administrators = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
    dacl = win32security.ACL()
    inherit = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    for sid in (local_system, administrators):
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit, ntsecuritycon.FILE_ALL_ACCESS, sid)
    operator_rights = ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_TRAVERSE
    if operator_write:
        operator_rights |= ntsecuritycon.FILE_GENERIC_WRITE | ntsecuritycon.FILE_ADD_FILE
    dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit, operator_rights, user_sid)
    return dacl


def _ensure_protected_directory(path, user_sid, *, operator_write):
    import win32file
    import win32security

    path = Path(path)
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
        raise RuntimeError("Windows sensor service directory has an unsafe parent")
    try:
        info = path.lstat()
    except FileNotFoundError:
        descriptor = win32security.SECURITY_DESCRIPTOR()
        descriptor.Initialize()
        descriptor.SetSecurityDescriptorDacl(1, _directory_acl(user_sid, operator_write=operator_write), 0)
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        try:
            win32file.CreateDirectory(str(path), attributes)
        except win32file.error as exc:
            if getattr(exc, "winerror", None) != 183:  # ERROR_ALREADY_EXISTS; validate the raced path below
                raise
        info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or bool(
        info.st_file_attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    ):
        raise RuntimeError("Windows sensor service directory must be a real directory, not a reparse point")
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        _directory_acl(user_sid, operator_write=operator_write),
        None,
    )


def _set_directory_acl(path, user_sid, *, operator_write):
    path = Path(path)
    root = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KingsGuard"
    if path != root and root not in path.parents:
        raise RuntimeError("Windows sensor service path is outside its ProgramData root")
    _ensure_protected_directory(root, user_sid, operator_write=False)
    if path != root:
        _ensure_protected_directory(path, user_sid, operator_write=operator_write)


def install_sensor_service(config_path=None, status_path=None):
    if os.name != "nt":
        raise RuntimeError("The Windows sensor service can only be installed on Windows")
    import win32service

    config, status, state = service_paths(config_path, status_path)
    _set_directory_acl(config.parent, _current_user_sid(), operator_write=True)
    _set_directory_acl(status.parent, _current_user_sid(), operator_write=False)
    _set_directory_acl(state, _current_user_sid(), operator_write=False)
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
    service = None
    created = False
    try:
        try:
            service = win32service.CreateService(
                manager,
                SERVICE_NAME,
                SERVICE_DISPLAY_NAME,
                win32service.SERVICE_ALL_ACCESS,
                win32service.SERVICE_WIN32_OWN_PROCESS,
                win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL,
                _service_command(config, status),
                None,
                0,
                None,
                "LocalSystem",
                None,
            )
            created = True
        except win32service.error as exc:
            if getattr(exc, "winerror", None) != 1073:  # ERROR_SERVICE_EXISTS
                raise
            service = win32service.OpenService(manager, SERVICE_NAME, win32service.SERVICE_ALL_ACCESS)
            win32service.ChangeServiceConfig(
                service,
                win32service.SERVICE_NO_CHANGE,
                win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL,
                _service_command(config, status),
                None,
                0,
                None,
                "LocalSystem",
                None,
                SERVICE_DISPLAY_NAME,
            )
        win32service.ChangeServiceConfig2(
            service,
            win32service.SERVICE_CONFIG_DESCRIPTION,
            SERVICE_DESCRIPTION,
        )
        win32service.ChangeServiceConfig2(
            service,
            win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
            {
                "ResetPeriod": 86400,
                "RebootMsg": "",
                "Command": "",
                "Actions": [(win32service.SC_ACTION_RESTART, 5000), (win32service.SC_ACTION_RESTART, 15000)],
            },
        )
        if not created:
            status = win32service.QueryServiceStatus(service)[1]
            if status != win32service.SERVICE_STOPPED:
                if status != win32service.SERVICE_STOP_PENDING:
                    try:
                        win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
                    except win32service.error as exc:
                        if getattr(exc, "winerror", None) not in {1062, 1061}:  # stopped / control pending
                            raise
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if win32service.QueryServiceStatus(service)[1] == win32service.SERVICE_STOPPED:
                        break
                    time.sleep(0.25)
                else:
                    raise RuntimeError("KingsGuard sensor service did not stop before its runtime was updated")
        try:
            win32service.StartService(service, None)
        except win32service.error as exc:
            if getattr(exc, "winerror", None) != 1056:  # ERROR_SERVICE_ALREADY_RUNNING
                raise
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def uninstall_sensor_service():
    if os.name != "nt":
        return
    import win32con
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    service = None
    try:
        try:
            service = win32service.OpenService(
                manager,
                SERVICE_NAME,
                win32service.SERVICE_STOP | win32con.DELETE | win32service.SERVICE_QUERY_STATUS,
            )
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:  # ERROR_SERVICE_DOES_NOT_EXIST
                return
            raise
        status = win32service.QueryServiceStatus(service)
        if status[1] != win32service.SERVICE_STOPPED:
            try:
                win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
            except win32service.error as exc:
                if getattr(exc, "winerror", None) not in {1062, 1061}:  # not running / control pending
                    raise
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if win32service.QueryServiceStatus(service)[1] == win32service.SERVICE_STOPPED:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("KingsGuard sensor service did not stop before uninstall")
        win32service.DeleteService(service)
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def service_state():
    if os.name != "nt":
        return {"installed": False, "state": "unavailable"}
    import win32service

    try:
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    except win32service.error:
        return {"installed": False, "state": "unavailable"}
    service = None
    try:
        try:
            service = win32service.OpenService(manager, SERVICE_NAME, win32service.SERVICE_QUERY_STATUS)
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:
                return {"installed": False, "state": "not_installed"}
            return {"installed": False, "state": "unavailable"}
        state = win32service.QueryServiceStatus(service)[1]
        names = {
            win32service.SERVICE_STOPPED: "stopped",
            win32service.SERVICE_START_PENDING: "starting",
            win32service.SERVICE_STOP_PENDING: "stopping",
            win32service.SERVICE_RUNNING: "running",
            win32service.SERVICE_CONTINUE_PENDING: "starting",
            win32service.SERVICE_PAUSE_PENDING: "stopping",
            win32service.SERVICE_PAUSED: "stopped",
        }
        return {"installed": True, "state": names.get(state, "unknown")}
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def read_service_status(path):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if path.is_symlink() or not path.is_file() or info.st_size > 16_384:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) and data.get("service") == SERVICE_NAME else None


def _api_is_ready(api_url):
    try:
        response = httpx.get(api_url.rstrip("/") + "/api/health", timeout=2, follow_redirects=False, trust_env=False)
        return response.status_code == 200 and response.json().get("service") == "KingsGuard"
    except (httpx.HTTPError, ValueError):
        return False


def _watch_collector_output(process, metrics, lock):
    """Drain child output, retaining only the network collector's bounded status fields."""
    if getattr(process, "stdout", None) is None:
        return
    allowed_statuses = {"starting", "running", "stopping", "stopped", "failed"}
    for line in process.stdout:
        if len(line) > 4096:
            continue
        try:
            message = json.loads(line)
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(message, dict):
            continue
        with lock:
            status = message.get("status")
            if status in allowed_statuses:
                metrics["status"] = status
            for key in COLLECTOR_COUNTERS:
                value = message.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**12:
                    metrics[key] = value
            send_error = message.get("last_send_error")
            if "last_send_error" in message and (
                send_error is None or isinstance(send_error, str) and re.fullmatch(r"[a-z0-9_]{1,80}", send_error)
            ):
                metrics["last_send_error"] = send_error
            outbox_error = message.get("outbox_error")
            if "outbox_error" in message and (
                outbox_error is None or isinstance(outbox_error, str) and outbox_error in OUTBOX_ERRORS
            ):
                metrics["outbox_error"] = outbox_error
            error = message.get("error")
            if isinstance(error, str) and len(error) <= 240:
                metrics["error"] = error


def _metrics_snapshot(metrics, lock):
    with lock:
        return dict(metrics)


def _start_collector(config, state_dir, secret, api_url):
    args = collector_command(config, state_dir)
    process = subprocess.Popen(
        args,
        cwd=str(Path(sys.executable).resolve().parent),
        env=_service_environment(secret, api_url),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
        close_fds=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    metrics = {}
    lock = threading.Lock()
    output_thread = threading.Thread(
        target=_watch_collector_output,
        args=(process, metrics, lock),
        daemon=True,
        name="kg-sensor-output",
    )
    output_thread.start()
    return process, metrics, lock, output_thread


def collector_command(config, state_dir, executable=None):
    """Return fixed process arguments and a minimized child environment for one approved sensor."""
    executable = str(executable or sys.executable)
    args = [executable, "--windows-sensor" if config.mode == "events" else "--network-sensor"]
    args.extend(("--api-url", config.api_url, "--sensor-id", config.sensor_id, "--asset-id", config.asset_id))
    if config.mode == "events":
        args.extend(("--poll-seconds", str(10), "--state-file", str(Path(state_dir) / f"{config.sensor_id}.json")))
        args.append("--stop-on-stdin-close")
        for channel in config.channels:
            args.extend(("--channel", channel))
        if config.include_firewall_log:
            args.append("--include-firewall-log")
    else:
        args.extend(("--interface-id", config.interface_id, "--stop-on-stdin-close"))
    return args


def _service_environment(secret, api_url):
    allowed = {"path", "systemroot", "windir", "temp", "tmp", "programdata", "programfiles", "programfiles(x86)"}
    environment = {key: value for key, value in os.environ.items() if key.casefold() in allowed}
    environment["SENTINEL_SENSOR_SECRET"] = secret
    environment["SENTINEL_LOCAL_API_URL"] = api_url
    environment["SENTINEL_SENSOR_SERVICE_STATUS"] = "1"
    environment["SENTINEL_RUNTIME_DATA_DIR"] = str(
        Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KingsGuard"
    )
    return environment


def _stop_child(process, timeout=8):
    if not process or process.poll() is not None:
        return
    try:
        if process.stdin:
            process.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def _write_status(path, *, collector_status, config=None, error=None, started_at=None, metrics=None):
    metric_snapshot = {}
    if config and config.mode in {"events", "network"}:
        metric_snapshot = {key: None for key in COLLECTOR_COUNTERS}
        metric_snapshot.update({"last_send_error": None, "outbox_error": None, "error": None})
        if metrics:
            metric_snapshot.update(metrics)
    data = {
        "service": SERVICE_NAME,
        "service_status": "running",
        "collector_status": collector_status,
        "sensor_id": config.sensor_id if config else None,
        "asset_id": config.asset_id if config else None,
        "mode": config.mode if config else None,
        "interface_id": config.interface_id if config else None,
        "channels": config.channels if config else [],
        "include_firewall_log": config.include_firewall_log if config else False,
        "metrics": metric_snapshot,
        "started_at": started_at,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "error": error[:240] if error else None,
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    _atomic_replace(temporary, path)


def run_service_worker(config_path, status_path, stop_event=None, *, poll_seconds=POLL_SECONDS):
    """Poll a typed control file and manage exactly one pre-approved sensor child at a time."""
    stop_event = stop_event or threading.Event()
    config_path = Path(config_path)
    status_path = Path(status_path)
    state_dir = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KingsGuard" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    child = None
    output_thread = None
    metrics = {}
    metrics_lock = threading.Lock()
    config = None
    fingerprint = None
    started_at = None
    retained_config = None
    retained_metrics = {}
    retained_error = None
    retained_started_at = None
    next_start = 0.0
    collector_status = "idle"
    error = None
    next_health_check = 0.0
    try:
        while not stop_event.is_set():
            try:
                raw = config_path.read_bytes() if config_path.exists() else b""
                if len(raw) > MAX_CONFIG_BYTES:
                    raise ValueError("Sensor service configuration exceeds the size limit")
                current_fingerprint = hashlib.sha256(raw).hexdigest() if raw else None
                if current_fingerprint != fingerprint:
                    _stop_child(child)
                    if output_thread:
                        output_thread.join(timeout=1)
                    if config:
                        retained_config = config
                        retained_metrics = _metrics_snapshot(metrics, metrics_lock)
                        retained_error = None
                        retained_started_at = started_at
                    child = None
                    output_thread = None
                    metrics = {}
                    config = read_service_config(config_path) if raw else None
                    fingerprint = current_fingerprint
                    started_at = None
                    error = None
                    next_start = 0
                    next_health_check = 0
                    collector_status = "idle" if config is None else "waiting_for_api"
                    if config:
                        retained_config = config
                        retained_metrics = {}
                        retained_error = None
                        retained_started_at = None
                if child and child.poll() is not None:
                    code = child.returncode
                    _stop_child(child)
                    if output_thread:
                        output_thread.join(timeout=1)
                    child = None
                    output_thread = None
                    collector_status = "failed"
                    error = f"Authorized sensor process exited ({code})"
                    next_start = time.monotonic() + RETRY_SECONDS
                if child and config and time.monotonic() >= next_health_check:
                    next_health_check = time.monotonic() + 5
                    if not _api_is_ready(config.api_url):
                        _stop_child(child)
                        if output_thread:
                            output_thread.join(timeout=1)
                        child = None
                        output_thread = None
                        collector_status = "waiting_for_api"
                        error = "Local KingsGuard API is unavailable; collection is paused until it recovers."
                        next_start = time.monotonic() + 5
                if config and child is None and time.monotonic() >= next_start:
                    if _api_is_ready(config.api_url):
                        secret = unprotect_sensor_secret(config.protected_secret)
                        child, metrics, metrics_lock, output_thread = _start_collector(
                            config, state_dir, secret, config.api_url
                        )
                        collector_status = "running"
                        started_at = datetime.now(timezone.utc).isoformat()
                        error = None
                        next_health_check = time.monotonic() + 5
                    else:
                        collector_status = "waiting_for_api"
                        next_start = time.monotonic() + 5
                status_config = config or retained_config
                _write_status(
                    status_path,
                    collector_status=collector_status if config else ("stopped" if retained_config else "idle"),
                    config=status_config,
                    error=error if config else retained_error,
                    started_at=started_at if config else retained_started_at,
                    metrics=(
                        _metrics_snapshot(metrics, metrics_lock)
                        if config and config.mode in {"events", "network"}
                        else retained_metrics
                        if status_config and status_config.mode in {"events", "network"}
                        else None
                    ),
                )
            except (OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
                _stop_child(child)
                child = None
                collector_status = "failed"
                error = str(exc)[:240]
                _write_status(
                    status_path,
                    collector_status=collector_status,
                    config=config,
                    error=error,
                    metrics=(
                        _metrics_snapshot(metrics, metrics_lock)
                        if config and config.mode in {"events", "network"}
                        else None
                    ),
                )
                next_start = time.monotonic() + RETRY_SECONDS
            stop_event.wait(poll_seconds)
    finally:
        _stop_child(child)
        if output_thread:
            output_thread.join(timeout=1)
        if config:
            retained_config = config
            retained_metrics = _metrics_snapshot(metrics, metrics_lock)
            retained_error = None
            retained_started_at = started_at
        status_config = config or retained_config
        _write_status(
            status_path,
            collector_status="stopped",
            config=status_config,
            error=None,
            started_at=started_at if config else retained_started_at,
            metrics=(
                _metrics_snapshot(metrics, metrics_lock)
                if config and config.mode in {"events", "network"}
                else retained_metrics
                if status_config and status_config.mode in {"events", "network"}
                else None
            ),
        )


def _require_windows_service_modules():
    if os.name != "nt":
        raise RuntimeError("Windows service management is available only on Windows")
    try:
        import servicemanager
        import win32service
        import win32serviceutil
    except ImportError as exc:
        raise RuntimeError("The Windows service runtime is missing its pywin32 components") from exc
    return servicemanager, win32service, win32serviceutil


def run_as_windows_service(config_path, status_path):
    servicemanager, _win32service, win32serviceutil = _require_windows_service_modules()

    class KingsGuardSensorService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(1)  # SERVICE_STOP_PENDING
            self.stop_event.set()

        def SvcDoRun(self):
            servicemanager.LogInfoMsg(f"{SERVICE_NAME} started")
            try:
                run_service_worker(config_path, status_path, self.stop_event)
            except Exception as exc:
                servicemanager.LogErrorMsg(f"{SERVICE_NAME} failed: {type(exc).__name__}")
                raise
            finally:
                servicemanager.LogInfoMsg(f"{SERVICE_NAME} stopped")

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(KingsGuardSensorService)
    servicemanager.StartServiceCtrlDispatcher()


def run_console_worker(config_path, status_path):
    """Run the same fixed worker against a console control pipe for packaged smoke checks."""
    stop_event = threading.Event()

    def stop_when_pipe_closes():
        try:
            sys.stdin.buffer.read(1)
        except (AttributeError, OSError, ValueError):
            pass
        stop_event.set()

    threading.Thread(target=stop_when_pipe_closes, daemon=True, name="kg-service-smoke-stop").start()
    run_service_worker(config_path, status_path, stop_event)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install or run the fixed KingsGuard Windows sensor service")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--install", action="store_true")
    mode.add_argument("--uninstall", action="store_true")
    mode.add_argument("--service", action="store_true")
    mode.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--validate-config", action="store_true")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--status", type=Path)
    args = parser.parse_args(argv)
    config, status, _state = service_paths(args.config, args.status)
    if args.validate_config:
        parsed = read_service_config(config)
        if parsed is None:
            raise ValueError("Sensor service config is missing")
        print("KG_SENSOR_SERVICE_CONFIG_VALID")
    elif args.install:
        install_sensor_service(config, status)
    elif args.uninstall:
        uninstall_sensor_service()
    elif args.service:
        run_as_windows_service(config, status)
    elif args.worker:
        run_console_worker(config, status)


if __name__ == "__main__":
    main()

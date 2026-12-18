"""Installable, one-asset Windows Event Log sensor service for remote endpoints."""

import argparse
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .windows_sensor import CHANNELS, SensorPairingResponse, tls_context, validate_configuration
from .windows_sensor_service import protect_sensor_secret, unprotect_sensor_secret

SERVICE_NAME = "KingsGuardRemoteSensor"
SERVICE_DISPLAY_NAME = "KingsGuard Remote Windows Sensor"
SERVICE_DESCRIPTION = "Forwards approved Windows security telemetry to the configured KingsGuard HTTPS gateway."
CONFIG_VERSION = 1
MAX_CONFIG_BYTES = 16_384
POLL_SECONDS = 1
COLLECTOR_RESTART_SECONDS = 10
SENSOR_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")
ASSET_PATTERN = re.compile(r"^[a-zA-Z0-9_.:@-]{1,120}$")
SERVICE_STATUSES = {"starting", "running", "restarting", "stopped", "failed"}
COLLECTOR_HEALTH_STATUSES = {"starting", "running", "stopping", "stopped", "failed"}
COLLECTOR_OUTBOX_ERRORS = {"spool_full", "spool_corrupt", "spool_error"}
COLLECTOR_PHASES = {
    "process_started", "entrypoint", "initializing", "heartbeat_pending", "collecting", "retry_wait", "running"
}
COLLECTOR_STDERR_CATEGORIES = {
    "runtime_loader", "missing_module", "access_denied", "tls_error", "argument_error", "python_exception", "stderr_output"
}
COLLECTOR_EXCEPTION_TYPES = {
    "AttributeError", "ConnectionError", "FileNotFoundError", "ImportError", "IndexError", "KeyError",
    "MemoryError", "ModuleNotFoundError", "NameError", "NotImplementedError", "OSError", "PermissionError",
    "RuntimeError", "SSL.Error", "SystemError", "SystemExit", "TimeoutError", "TypeError", "ValueError",
    "pywintypes.error", "win32service.error",
}


class RemoteSensorConfig(BaseModel):
    """Strict single-asset configuration; secrets are DPAPI ciphertext only."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    generation: int = Field(ge=1, le=2**63 - 1)
    api_url: str = Field(min_length=9, max_length=2048)
    sensor_id: str = Field(min_length=1, max_length=80)
    asset_id: str = Field(min_length=1, max_length=120)
    protected_secret: str = Field(min_length=32, max_length=8192, repr=False)
    channels: list[str] = Field(max_length=len(CHANNELS))
    include_firewall_log: bool
    ca_bundle: str | None = Field(default=None, max_length=2048)

    @field_validator("api_url")
    @classmethod
    def https_gateway_origin_only(cls, value):
        try:
            parsed = urlparse(value)
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Remote sensor gateway address is invalid") from exc
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError("Remote sensor gateway must be an HTTPS origin without credentials or a path")
        return value.rstrip("/")

    @field_validator("sensor_id")
    @classmethod
    def valid_sensor_id(cls, value):
        if not SENSOR_PATTERN.fullmatch(value):
            raise ValueError("Sensor ID contains unsupported characters")
        return value

    @field_validator("asset_id")
    @classmethod
    def valid_asset_id(cls, value):
        if not ASSET_PATTERN.fullmatch(value):
            raise ValueError("Asset ID contains unsupported characters")
        return value

    @field_validator("protected_secret")
    @classmethod
    def protected_key_is_bounded_base64(cls, value):
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError("Protected sensor key is malformed") from exc
        if len(decoded) < 32 or len(decoded) > 4096:
            raise ValueError("Protected sensor key has an invalid size")
        return value

    @field_validator("ca_bundle")
    @classmethod
    def ca_bundle_is_absolute_and_regular(cls, value):
        if value is None:
            return value
        path = Path(value)
        try:
            info = path.lstat()
        except OSError as exc:
            raise ValueError("Organization CA bundle is unavailable") from exc
        reparse = bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
        if not path.is_absolute() or not stat.S_ISREG(info.st_mode) or path.is_symlink() or reparse:
            raise ValueError("Organization CA bundle must be an absolute regular file")
        return str(path)

    @model_validator(mode="after")
    def validate_sources(self):
        if not self.channels and not self.include_firewall_log:
            raise ValueError("Select at least one approved Windows event source")
        if len(set(self.channels)) != len(self.channels) or any(channel not in CHANNELS for channel in self.channels):
            raise ValueError("Windows sensor channels are not allowlisted")
        return self


def service_paths():
    root = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "KingsGuardRemoteSensor"
    return root, root / "control" / "sensor.json", root / "status" / "service-status.json", root / "state"


def _is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _check_regular_file(path, max_bytes=MAX_CONFIG_BYTES):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.is_symlink() or _is_reparse(info) or info.st_size > max_bytes:
        raise ValueError("Remote sensor file is not a bounded regular file")
    return info


def read_config(path=None):
    _root, default_config, _status, _state = service_paths()
    target = Path(path or default_config)
    try:
        _check_regular_file(target)
    except FileNotFoundError:
        return None
    try:
        return RemoteSensorConfig.model_validate_json(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("Remote sensor configuration is invalid") from exc


def write_config(path, config):
    target = Path(path)
    validated = config if isinstance(config, RemoteSensorConfig) else RemoteSensorConfig.model_validate(config)
    encoded = validated.model_dump_json().encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ValueError("Remote sensor configuration exceeds the size limit")
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    for candidate in (target, temporary):
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or candidate.is_symlink() or _is_reparse(info):
            raise ValueError("Remote sensor configuration path must be a regular file")
    try:
        with temporary.open("wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        _replace_atomically(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return validated


def _replace_atomically(source, destination):
    for attempt in range(10):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == 9:
                raise
            time.sleep(0.02)


def _directory_acl():
    import ntsecuritycon
    import win32security

    system = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid, None)
    administrators = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
    dacl = win32security.ACL()
    inherit = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
    for sid in (system, administrators):
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit, ntsecuritycon.FILE_ALL_ACCESS, sid)
    return dacl


def _ensure_acl_directory(path):
    import win32file
    import win32security

    path = Path(path)
    parent = path.parent
    if not parent.is_dir() or parent.is_symlink() or _is_reparse(parent.lstat()):
        raise RuntimeError("Remote sensor storage has an unsafe parent directory")
    try:
        info = path.lstat()
    except FileNotFoundError:
        descriptor = win32security.SECURITY_DESCRIPTOR()
        descriptor.Initialize()
        descriptor.SetSecurityDescriptorDacl(1, _directory_acl(), 0)
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        try:
            win32file.CreateDirectory(str(path), attributes)
        except win32file.error as exc:
            if getattr(exc, "winerror", None) != 183:
                raise
        info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or path.is_symlink() or _is_reparse(info):
        raise RuntimeError("Remote sensor storage must be a real directory, not a reparse point")
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        _directory_acl(),
        None,
    )


def ensure_storage():
    if os.name != "nt":
        raise RuntimeError("Remote Windows sensor service is available only on Windows")
    root, config, status, state = service_paths()
    program_data = root.parent
    if not program_data.is_dir() or program_data.is_symlink() or _is_reparse(program_data.lstat()):
        raise RuntimeError("Windows ProgramData is unavailable or unsafe")
    _ensure_acl_directory(root)
    for directory in (config.parent, status.parent, state, root / "trust"):
        _ensure_acl_directory(directory)
    return root, config, status, state


def stage_ca_bundle(path):
    """Copy an operator-supplied public CA bundle into ACL-protected service storage."""
    if path is None:
        return None
    source = Path(path)
    try:
        _check_regular_file(source, max_bytes=1024 * 1024)
        data = source.read_bytes()
    except OSError as exc:
        raise ValueError("Organization CA bundle is unavailable") from exc
    if not data or len(data) > 1024 * 1024:
        raise ValueError("Organization CA bundle exceeds the 1 MiB limit")
    root, _config, _status, _state = ensure_storage()
    destination = root / "trust" / "organization-ca.pem"
    temporary = destination.with_name(destination.name + ".tmp")
    try:
        temporary.write_bytes(data)
        tls_context(temporary)
        _replace_atomically(temporary, destination)
    except (OSError, ValueError) as exc:
        raise ValueError("Organization CA bundle does not contain valid PEM certificates") from exc
    finally:
        temporary.unlink(missing_ok=True)
    return str(destination)


def make_remote_config(*, generation, api_url, sensor_id, asset_id, secret, channels, include_firewall_log=False, ca_bundle=None):
    if len(secret) < 32:
        raise ValueError("Paired sensor key is invalid")
    validate_configuration(
        api_url,
        sensor_id,
        asset_id,
        secret,
        channels,
        include_command_line=False,
        firewall_log=include_firewall_log,
        ca_bundle=ca_bundle,
    )
    protected = protect_sensor_secret(secret)
    return RemoteSensorConfig(
        version=CONFIG_VERSION,
        generation=generation,
        api_url=api_url,
        sensor_id=sensor_id,
        asset_id=asset_id,
        protected_secret=protected,
        channels=list(channels),
        include_firewall_log=include_firewall_log,
        ca_bundle=str(ca_bundle) if ca_bundle is not None else None,
    )


def pair_remote_sensor(api_url, token, sensor_id, asset_id, channels, include_firewall_log=False, ca_bundle=None):
    """Exchange the token once and retain the exact response used for validation."""
    if not isinstance(token, str) or not 40 <= len(token) <= 100 or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("One-time KingsGuard pairing token is malformed")
    RemoteSensorConfig.https_gateway_origin_only(api_url)
    validate_configuration(
        api_url,
        sensor_id,
        asset_id,
        "v" * 40,
        channels,
        firewall_log=include_firewall_log,
        ca_bundle=ca_bundle,
    )
    client = httpx.Client(timeout=20, follow_redirects=False, trust_env=False, verify=tls_context(ca_bundle))
    try:
        response = client.post(
            api_url.rstrip("/") + "/api/sensors/enroll",
            json={"token": token, "sensor_id": sensor_id, "asset_id": asset_id},
        )
        if response.status_code != 200:
            raise RuntimeError(
                f"KingsGuard pairing failed with HTTP {response.status_code}; request a fresh token if it expired"
            )
        try:
            result = SensorPairingResponse.model_validate(response.json())
        except (ValueError, TypeError):
            raise RuntimeError("KingsGuard returned an invalid pairing response") from None
        if result.sensor_id != sensor_id or result.asset_ids != [asset_id]:
            raise RuntimeError("KingsGuard pairing response is not restricted to the requested asset")
        return make_remote_config(
            generation=1,
            api_url=api_url,
            sensor_id=sensor_id,
            asset_id=asset_id,
            secret=result.secret,
            channels=channels,
            include_firewall_log=include_firewall_log,
            ca_bundle=ca_bundle,
        )
    except httpx.HTTPError:
        raise RuntimeError("KingsGuard pairing failed; verify the HTTPS gateway and certificate") from None
    finally:
        client.close()


def collector_command(config, state_dir, executable=None):
    """Build a fixed Event Log collector invocation; no shell, command content, or key arguments."""
    args = [str(executable or sys.executable), "--windows-sensor"]
    args.extend(("--api-url", config.api_url, "--sensor-id", config.sensor_id, "--asset-id", config.asset_id))
    args.extend(("--poll-seconds", "10", "--state-file", str(Path(state_dir) / f"{config.sensor_id}.json")))
    args.extend(("--spool-dir", str(Path(state_dir) / f"{config.sensor_id}.spool"), "--stop-on-stdin-close"))
    for channel in config.channels:
        args.extend(("--channel", channel))
    if config.include_firewall_log:
        args.append("--include-firewall-log")
    if config.ca_bundle:
        args.extend(("--ca-bundle", config.ca_bundle))
    return args


def _collector_environment(secret, runtime_data_dir=None):
    allowed = {"path", "systemroot", "windir", "temp", "tmp", "programdata", "programfiles", "programfiles(x86)"}
    environment = {key: value for key, value in os.environ.items() if key.casefold() in allowed}
    environment["SENTINEL_SENSOR_SECRET"] = secret
    environment["SENTINEL_SENSOR_SERVICE_STATUS"] = "1"
    if runtime_data_dir is not None:
        environment["SENTINEL_RUNTIME_DATA_DIR"] = str(Path(runtime_data_dir))
    return environment


def start_collector(config, state_dir, secret, executable=None):
    args = collector_command(config, state_dir, executable)
    process = subprocess.Popen(
        args,
        cwd=str(Path(executable or sys.executable).resolve().parent),
        env=_collector_environment(secret, state_dir),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        shell=False,
        close_fds=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    health = {"status": "starting", "phase": "process_started"}
    health_lock = threading.Lock()
    output_thread = threading.Thread(
        target=_watch_collector_output,
        args=(process, health, health_lock),
        daemon=True,
        name="kg-remote-sensor-output",
    )
    error_thread = threading.Thread(
        target=_watch_collector_stderr,
        args=(process, health, health_lock),
        daemon=True,
        name="kg-remote-sensor-errors",
    )
    output_thread.start()
    error_thread.start()
    process._kg_collector_health = (health, health_lock, output_thread, error_thread)
    return process


def _watch_collector_output(process, health, health_lock):
    """Retain only bounded health codes from the collector's structured output."""
    stream = getattr(process, "stdout", None)
    if stream is None:
        return
    while True:
        line = stream.readline(4097)
        if not line:
            return
        if len(line) > 4096:
            while line and not line.endswith("\n"):
                line = stream.readline(4097)
            continue
        try:
            message = json.loads(line)
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(message, dict):
            continue
        with health_lock:
            status = message.get("status")
            if isinstance(status, str) and status in COLLECTOR_HEALTH_STATUSES:
                health["status"] = status
            phase = message.get("phase")
            if isinstance(phase, str) and phase in COLLECTOR_PHASES:
                health["phase"] = phase
            send_error = message.get("last_send_error")
            if "last_send_error" in message and (
                send_error is None
                or isinstance(send_error, str)
                and re.fullmatch(r"[a-z0-9_]{1,80}", send_error)
            ):
                health["last_send_error"] = send_error
            outbox_error = message.get("outbox_error")
            if "outbox_error" in message and (
                outbox_error is None
                or isinstance(outbox_error, str)
                and outbox_error in COLLECTOR_OUTBOX_ERRORS
            ):
                health["outbox_error"] = outbox_error


def _watch_collector_stderr(process, health, health_lock):
    """Reduce stderr to a small error category without retaining the text."""
    stream = getattr(process, "stderr", None)
    if stream is None:
        return
    while True:
        line = stream.readline(4097)
        if not line:
            return
        if len(line) > 4096:
            while line and not line.endswith("\n"):
                line = stream.readline(4097)
            line = "diagnostic line exceeded the size limit"
        folded = line.casefold()
        if any(marker in folded for marker in ("python dll", "failed to load", "bootloader", "pyi_rth")):
            category = "runtime_loader"
        elif "no module named" in folded or "modulenotfounderror" in folded:
            category = "missing_module"
        elif "access is denied" in folded or "permissionerror" in folded:
            category = "access_denied"
        elif "sslerror" in folded or "tls" in folded or "certificate verify failed" in folded:
            category = "tls_error"
        elif "usage:" in folded or "unrecognized arguments" in folded:
            category = "argument_error"
        elif "traceback" in folded or "exception" in folded:
            category = "python_exception"
        else:
            category = "stderr_output"
        with health_lock:
            exception_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_.]{0,79})(?::|\s)", line)
            if exception_match and exception_match.group(1) in COLLECTOR_EXCEPTION_TYPES:
                category = "missing_module" if exception_match.group(1) == "ModuleNotFoundError" else "python_exception"
            health["stderr_category"] = category
            if exception_match and exception_match.group(1) in COLLECTOR_EXCEPTION_TYPES:
                health["stderr_exception_type"] = exception_match.group(1)
            frame_match = re.search(
                r'File "[^"\r\n]*[\\/]([A-Za-z0-9_.-]{1,80}\.py)", line ([0-9]{1,6})', line
            )
            if frame_match:
                health["stderr_source_file"] = frame_match.group(1)
                health["stderr_source_line"] = int(frame_match.group(2))


def _sanitize_collector_health(value):
    if not isinstance(value, dict):
        return {}
    health = {}
    status = value.get("status")
    if isinstance(status, str) and status in COLLECTOR_HEALTH_STATUSES:
        health["status"] = status
    phase = value.get("phase")
    if isinstance(phase, str) and phase in COLLECTOR_PHASES:
        health["phase"] = phase
    send_error = value.get("last_send_error")
    if send_error is None or isinstance(send_error, str) and re.fullmatch(r"[a-z0-9_]{1,80}", send_error):
        if "last_send_error" in value:
            health["last_send_error"] = send_error
    outbox_error = value.get("outbox_error")
    if outbox_error is None or isinstance(outbox_error, str) and outbox_error in COLLECTOR_OUTBOX_ERRORS:
        if "outbox_error" in value:
            health["outbox_error"] = outbox_error
    stderr_category = value.get("stderr_category")
    if isinstance(stderr_category, str) and stderr_category in COLLECTOR_STDERR_CATEGORIES:
        health["stderr_category"] = stderr_category
    exception_type = value.get("stderr_exception_type")
    if isinstance(exception_type, str) and exception_type in COLLECTOR_EXCEPTION_TYPES:
        health["stderr_exception_type"] = exception_type
    source_file = value.get("stderr_source_file")
    if isinstance(source_file, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}\.py", source_file):
        health["stderr_source_file"] = source_file
    source_line = value.get("stderr_source_line")
    if isinstance(source_line, int) and not isinstance(source_line, bool) and 1 <= source_line <= 100_000:
        health["stderr_source_line"] = source_line
    process_alive = value.get("process_alive")
    if isinstance(process_alive, bool):
        health["process_alive"] = process_alive
    exit_code = value.get("process_exit_code")
    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and -(2**31) <= exit_code <= 2**32 - 1:
        health["process_exit_code"] = exit_code
    return health


def collector_health(process):
    """Return a copy of the collector's allowlisted health fields."""
    state = getattr(process, "_kg_collector_health", None)
    if isinstance(state, tuple) and len(state) == 4:
        health, health_lock, _output_thread, _error_thread = state
        with health_lock:
            snapshot = dict(health)
    else:
        snapshot = {}
    if process is not None and callable(getattr(process, "poll", None)):
        exit_code = process.poll()
        snapshot["process_alive"] = exit_code is None
        if exit_code is not None:
            snapshot["process_exit_code"] = exit_code
    return _sanitize_collector_health(snapshot)


def stop_collector(process, timeout=10):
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


def write_status(path, *, collector_status, config=None, error=None, started_at=None, health=None):
    if collector_status not in SERVICE_STATUSES:
        raise ValueError("Remote sensor status is not allowlisted")
    status = {
        "service": SERVICE_NAME,
        "collector_status": collector_status,
        "sensor_id": config.sensor_id if config else None,
        "asset_id": config.asset_id if config else None,
        "started_at": started_at,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "error": error if error in {"config_invalid", "credential_unavailable", "collector_start_failed", "collector_exited"} else None,
        "collector_health": _sanitize_collector_health(health),
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    try:
        temporary.write_text(json.dumps(status, separators=(",", ":")), encoding="utf-8")
        _replace_atomically(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def run_service_worker(config_path, status_path, stop_event, *, poll_seconds=POLL_SECONDS, executable=None):
    """Run one fixed child collector and restart it at a bounded interval after exit."""
    if os.name == "nt":
        _root, _config_default, _status_default, state_dir = ensure_storage()
    else:
        _root, _config_default, _status_default, state_dir = service_paths()
    config = read_config(config_path)
    if config is None:
        write_status(status_path, collector_status="failed", error="config_invalid")
        return
    try:
        secret = unprotect_sensor_secret(config.protected_secret)
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError("key")
    except Exception:
        write_status(status_path, collector_status="failed", config=config, error="credential_unavailable")
        return
    process = None
    last_health = {}
    started_at = None
    next_start = 0.0
    state = "starting"
    error = None
    try:
        while not stop_event.is_set():
            try:
                if process is not None and process.poll() is not None:
                    last_health = collector_health(process)
                    stop_collector(process, timeout=0)
                    process = None
                    state = "restarting"
                    error = "collector_exited"
                    next_start = time.monotonic() + COLLECTOR_RESTART_SECONDS
                if process is None and time.monotonic() >= next_start:
                    process = start_collector(config, state_dir, secret, executable)
                    last_health = collector_health(process)
                    started_at = datetime.now(timezone.utc).isoformat()
                    state = "running"
                    error = None
                write_status(
                    status_path,
                    collector_status=state,
                    config=config,
                    error=error,
                    started_at=started_at,
                    health=collector_health(process) if process is not None else last_health,
                )
            except (OSError, RuntimeError, ValueError):
                if process is not None:
                    stop_collector(process)
                    process = None
                state = "restarting"
                error = "collector_start_failed"
                next_start = time.monotonic() + COLLECTOR_RESTART_SECONDS
                write_status(status_path, collector_status=state, config=config, error=error, started_at=started_at)
            stop_event.wait(max(0.05, poll_seconds))
    finally:
        stop_collector(process)
        write_status(
            status_path,
            collector_status="stopped",
            config=config,
            started_at=started_at,
            health=collector_health(process) if process is not None else last_health,
        )


def _service_command(config, status):
    executable = Path(sys.executable).resolve()
    return f'"{executable}" --remote-sensor-service --service --config "{Path(config).resolve()}" --status "{Path(status).resolve()}"'


def _stop_and_wait(win32service, service, timeout=15):
    current = win32service.QueryServiceStatus(service)[1]
    if current == win32service.SERVICE_STOPPED:
        return
    if current != win32service.SERVICE_STOP_PENDING:
        try:
            win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
        except win32service.error as exc:
            if getattr(exc, "winerror", None) not in {1062, 1061}:
                raise
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if win32service.QueryServiceStatus(service)[1] == win32service.SERVICE_STOPPED:
            return
        time.sleep(0.25)
    raise RuntimeError("KingsGuard remote sensor service did not stop in time")


def _win32_error_code(exc):
    code = getattr(exc, "winerror", None)
    if type(code) is int and 0 <= code <= 65535:
        return code
    args = getattr(exc, "args", ())
    if args and type(args[0]) is int and 0 <= args[0] <= 65535:
        return args[0]
    return None


def install_service(config_path=None, status_path=None):
    if os.name != "nt":
        raise RuntimeError("Remote Windows sensor service is available only on Windows")
    import win32service

    _root, default_config, default_status, _state = ensure_storage()
    config = Path(config_path or default_config)
    status = Path(status_path or default_status)
    if read_config(config) is None:
        raise RuntimeError("Pair the remote sensor before installing its service")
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
            if getattr(exc, "winerror", None) != 1073:
                raise
            service = win32service.OpenService(manager, SERVICE_NAME, win32service.SERVICE_ALL_ACCESS)
            _stop_and_wait(win32service, service)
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
        win32service.ChangeServiceConfig2(service, win32service.SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTION)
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
            _stop_and_wait(win32service, service)
        try:
            win32service.StartService(service, None)
        except win32service.error as exc:
            if getattr(exc, "winerror", None) != 1056:
                raise
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def uninstall_service():
    if os.name != "nt":
        return

    stage = "open_scm"
    manager = None
    service = None
    try:
        import win32con
        import win32service

        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        stage = "open_service"
        try:
            service = win32service.OpenService(
                manager,
                SERVICE_NAME,
                win32service.SERVICE_STOP | win32con.DELETE | win32service.SERVICE_QUERY_STATUS,
            )
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:
                return
            raise
        stage = "stop_service"
        _stop_and_wait(win32service, service)
        stage = "delete_service"
        win32service.DeleteService(service)
    except Exception as exc:
        winerror = _win32_error_code(exc)
        if winerror is not None:
            reason = f"winerror_{winerror}"
        elif isinstance(exc, RuntimeError) and str(exc) == "KingsGuard remote sensor service did not stop in time":
            reason = "stop_timeout"
        else:
            reason = "operation_failed"
        raise RuntimeError(f"sensor_uninstall_{stage}_{reason}") from None
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        if manager:
            win32service.CloseServiceHandle(manager)


def purge_local_data():
    root, _config, _status, _state = service_paths()
    program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    expected_root = program_data / "KingsGuardRemoteSensor"
    if (
        not program_data.is_absolute()
        or root != expected_root
        or root.name != "KingsGuardRemoteSensor"
        or root.parent != program_data
    ):
        raise RuntimeError("Refusing to purge outside the fixed KingsGuard remote sensor directory")
    if not root.exists():
        return
    if root.is_symlink() or _is_reparse(root.lstat()):
        raise RuntimeError("Refusing to purge a reparse-point sensor directory")
    for child in root.rglob("*"):
        if child.is_symlink() or _is_reparse(child.lstat()):
            raise RuntimeError("Refusing to purge sensor data containing a reparse point")
    shutil.rmtree(root)


def run_as_windows_service(config_path, status_path):
    if os.name != "nt":
        raise RuntimeError("Remote Windows sensor service is available only on Windows")
    try:
        import servicemanager
        import win32service
        import win32serviceutil
    except ImportError as exc:
        raise RuntimeError("The remote Windows service runtime is missing its pywin32 components") from exc

    class KingsGuardRemoteSensorService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = SERVICE_DESCRIPTION

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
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
    servicemanager.PrepareToHostSingle(KingsGuardRemoteSensorService)
    servicemanager.StartServiceCtrlDispatcher()


def run_console_worker(config_path, status_path):
    stop_event = threading.Event()

    def stop_when_pipe_closes():
        try:
            sys.stdin.buffer.read(1)
        except (AttributeError, OSError, ValueError):
            pass
        stop_event.set()

    threading.Thread(target=stop_when_pipe_closes, daemon=True, name="kg-remote-sensor-stop").start()
    run_service_worker(config_path, status_path, stop_event)


def _configure_and_install(args, parser):
    token = os.environ.pop("SENTINEL_SENSOR_ENROLLMENT_TOKEN", "")
    os.environ.pop("SENTINEL_SENSOR_SECRET", None)
    _root, config_path, status_path, _state = ensure_storage()
    existing = read_config(config_path)
    requested = any((args.api_url, args.sensor_id, args.asset_id, args.channels, args.include_firewall_log, args.ca_bundle))
    if token:
        if existing and not args.replace_config:
            parser.error("A paired configuration already exists; use --replace-config to explicitly re-pair")
        if args.replace_config and not existing:
            parser.error("There is no existing configuration to replace")
        if not all((args.api_url, args.sensor_id, args.asset_id)):
            parser.error("First-time pairing requires --api-url, --sensor-id and --asset-id")
        if not args.channels and not args.include_firewall_log:
            parser.error("First-time pairing requires at least one --channel or --include-firewall-log")
        try:
            ca_bundle = stage_ca_bundle(args.ca_bundle)
            paired = pair_remote_sensor(
                args.api_url,
                token,
                args.sensor_id,
                args.asset_id,
                args.channels,
                args.include_firewall_log,
                ca_bundle,
            )
            generation = existing.generation + 1 if existing else 1
            paired = paired.model_copy(update={"generation": generation})
            write_config(config_path, paired)
        except (OSError, RuntimeError, ValueError, httpx.HTTPError) as exc:
            parser.error(str(exc))
    elif existing:
        if args.replace_config:
            parser.error("--replace-config requires a new one-time token")
        if requested:
            parser.error("An installed configuration is immutable without explicit re-pairing")
    else:
        parser.error("No paired sensor configuration exists; run Install-KingsGuardSensor.ps1 to pair this endpoint")
    try:
        install_service(config_path, status_path)
    except Exception as exc:
        parser.error(f"Remote sensor service installation failed: {type(exc).__name__}")
    print("KG_REMOTE_SENSOR_SERVICE_INSTALLED")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Install or manage the fixed KingsGuard remote Windows sensor")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--install", action="store_true", help="Pair on first install, or install/update from saved config")
    modes.add_argument("--uninstall", action="store_true")
    modes.add_argument("--service", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    modes.add_argument("--validate-config", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--config", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--status", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--api-url")
    parser.add_argument("--sensor-id")
    parser.add_argument("--asset-id")
    parser.add_argument("--channel", dest="channels", action="append", choices=CHANNELS, default=[])
    parser.add_argument("--include-firewall-log", action="store_true")
    parser.add_argument("--ca-bundle", type=Path)
    parser.add_argument("--replace-config", action="store_true")
    parser.add_argument("--purge-local-data", action="store_true")
    args = parser.parse_args(argv)
    root, default_config, default_status, _state = service_paths()
    config_path = args.config or default_config
    status_path = args.status or default_status
    if args.install:
        _configure_and_install(args, parser)
    elif args.uninstall:
        try:
            uninstall_service()
            if args.purge_local_data:
                purge_local_data()
        except Exception as exc:
            diagnostic = str(exc)
            if not re.fullmatch(
                r"sensor_uninstall_(?:open_scm|open_service|stop_service|delete_service)_(?:winerror_\d{1,5}|stop_timeout|operation_failed)",
                diagnostic,
            ):
                diagnostic = f"sensor_uninstall_failed_{type(exc).__name__}"
            parser.error(f"Remote sensor service removal failed: {diagnostic}")
        print("KG_REMOTE_SENSOR_SERVICE_REMOVED")
    elif args.validate_config:
        if read_config(config_path) is None:
            parser.error("Remote sensor configuration is missing")
        print("KG_REMOTE_SENSOR_CONFIG_VALID")
    elif args.service:
        run_as_windows_service(config_path, status_path)
    elif args.worker:
        run_console_worker(config_path, status_path)


if __name__ == "__main__":
    main()

"""Safe local HTTPS fixture and hosted-only real remote sensor lifecycle qualification."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERVICE_NAME = "KingsGuardRemoteSensor"
SENSOR_ID = "kg_ci_remote_sensor"
ASSET_ID = "kg_ci_remote_asset"
WORKFLOW_NAME = "Remote Windows sensor lifecycle qualification"
MAX_ENROLLMENT_BYTES = 2_048
MAX_HEARTBEAT_BYTES = 2_048
MAX_EVENT_BYTES = 2 * 1024 * 1024


class LifecycleGateway:
    """Loopback-only HTTPS endpoint that keeps test evidence to counters, not telemetry."""

    def __init__(self, scratch: Path):
        self.scratch = scratch
        self.sensor_secret = secrets.token_urlsafe(48)
        self.enrollment_token = secrets.token_urlsafe(40)
        self.sensor_id = SENSOR_ID
        self.asset_id = ASSET_ID
        self._lock = threading.Lock()
        self._consumed = False
        self._nonces: set[str] = set()
        self.heartbeat_attempts = 0
        self.rejected_heartbeats = 0
        self.heartbeats = 0
        self.event_count = 0

    def __enter__(self):
        self.ca_path = self.scratch / "lifecycle-test-ca.pem"
        certificate_path = self.scratch / "lifecycle-test-server.pem"
        key_path = self.scratch / "lifecycle-test-server-key.pem"
        _write_test_certificates(self.ca_path, certificate_path, key_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(certificate_path), str(key_path))

        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *_args):
                return

            def _reply(self, code, payload):
                encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def _body(self, limit):
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return None
                if length < 0 or length > limit:
                    return None
                return self.rfile.read(length)

            def do_POST(self):
                limit = MAX_ENROLLMENT_BYTES if self.path == "/api/sensors/enroll" else (
                    MAX_HEARTBEAT_BYTES if self.path == "/api/sensors/heartbeat" else MAX_EVENT_BYTES
                )
                body = self._body(limit)
                if body is None:
                    self._reply(413, {"error": "request_size"})
                    return
                try:
                    payload = json.loads(body)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._reply(400, {"error": "invalid_json"})
                    return
                if self.path == "/api/sensors/enroll":
                    owner._enroll(self, payload)
                elif self.path == "/api/sensors/heartbeat":
                    owner._heartbeat(self, body, payload)
                elif self.path == "/api/events":
                    owner._events(self, body, payload)
                else:
                    self._reply(404, {"error": "not_found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True, name="kg-ci-loopback-gateway")
        self.thread.start()
        self.api_url = f"https://127.0.0.1:{self.server.server_address[1]}"
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        for name in ("lifecycle-test-server-key.pem", "lifecycle-test-server.pem", "lifecycle-test-ca.pem"):
            (self.scratch / name).unlink(missing_ok=True)

    def _enroll(self, handler, payload):
        if not isinstance(payload, dict):
            handler._reply(400, {"error": "invalid_enrollment"})
            return
        with self._lock:
            if (
                self._consumed
                or payload.get("token") != self.enrollment_token
                or payload.get("sensor_id") != self.sensor_id
                or payload.get("asset_id") != self.asset_id
            ):
                handler._reply(401, {"error": "pairing_rejected"})
                return
            self._consumed = True
        handler._reply(
            200,
            {"sensor_id": self.sensor_id, "asset_ids": [self.asset_id], "secret": self.sensor_secret},
        )

    def _verify_signature(self, handler, body):
        sensor_id = handler.headers.get("X-Sensor-Id", "")
        timestamp = handler.headers.get("X-Sensor-Timestamp", "")
        nonce = handler.headers.get("X-Sensor-Nonce", "")
        signature = handler.headers.get("X-Sensor-Signature", "")
        try:
            stamp = int(timestamp)
        except ValueError:
            return False
        if (
            sensor_id != self.sensor_id
            or not nonce
            or len(nonce) > 80
            or abs(int(time.time()) - stamp) > 300
            or len(signature) != 64
        ):
            return False
        message = timestamp.encode() + b"." + nonce.encode() + b"." + body
        expected = hmac.new(self.sensor_secret.encode(), message, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return False
        with self._lock:
            if nonce in self._nonces:
                return False
            self._nonces.add(nonce)
        return True

    def _heartbeat(self, handler, body, payload):
        with self._lock:
            self.heartbeat_attempts += 1
        if not isinstance(payload, dict) or not self._verify_signature(handler, body):
            with self._lock:
                self.rejected_heartbeats += 1
            handler._reply(401, {"error": "heartbeat_rejected"})
            return
        with self._lock:
            self.heartbeats += 1
        handler._reply(200, {"status": "ok", "sensor_id": self.sensor_id})

    def _events(self, handler, body, payload):
        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list) or not self._verify_signature(handler, body):
            handler._reply(401, {"error": "events_rejected"})
            return
        # Discard event objects immediately; this gateway records no raw telemetry.
        count = len(events)
        with self._lock:
            self.event_count += count
        handler._reply(202, {"status": "queued", "accepted": count, "duplicates": 0})

    def wait_for_heartbeats(self, count, timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if self.heartbeats >= count:
                    return
            time.sleep(0.25)
        with self._lock:
            counts = (
                f"requests={self.heartbeat_attempts}, accepted={self.heartbeats}, "
                f"rejected={self.rejected_heartbeats}"
            )
        raise RuntimeError(f"Lifecycle collector did not send the expected signed heartbeat ({counts})")


def _write_test_certificates(ca_path: Path, certificate_path: Path, key_path: Path):
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KingsGuard CI lifecycle test CA")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    server_certificate = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    certificate_path.write_bytes(server_certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _archive_self_test(scratch: Path):
    file_contents = {
        "Install-KingsGuardSensor.ps1": b"install fixture",
        "Uninstall-KingsGuardSensor.ps1": b"uninstall fixture",
        "README.md": b"lifecycle package fixture",
        "payload/KingsGuardSensor/KingsGuardSensor.exe": b"sensor fixture bytes",
    }
    manifest = "".join(
        f"{hashlib.sha256(content).hexdigest()} *{name}\n"
        for name, content in sorted(file_contents.items())
    ).encode("ascii")
    valid_archive = scratch / "valid-package.zip"
    with zipfile.ZipFile(valid_archive, "w", compression=zipfile.ZIP_DEFLATED) as package:
        for name, content in file_contents.items():
            package.writestr(name, content)
        package.writestr("SHA256SUMS.txt", manifest)
    extracted = _extract_package(valid_archive, scratch / "valid-extracted")
    if (extracted / "payload/KingsGuardSensor/KingsGuardSensor.exe").read_bytes() != file_contents[
        "payload/KingsGuardSensor/KingsGuardSensor.exe"
    ]:
        raise RuntimeError("Lifecycle package self-test extracted unexpected sensor bytes")

    tampered_archive = scratch / "tampered-package.zip"
    tampered_contents = dict(file_contents)
    tampered_contents["payload/KingsGuardSensor/KingsGuardSensor.exe"] = b"tampered fixture bytes"
    with zipfile.ZipFile(tampered_archive, "w", compression=zipfile.ZIP_DEFLATED) as package:
        for name, content in tampered_contents.items():
            package.writestr(name, content)
        package.writestr("SHA256SUMS.txt", manifest)
    try:
        _extract_package(tampered_archive, scratch / "tampered-extracted")
    except RuntimeError as exc:
        if "checksum verification failed" not in str(exc):
            raise
    else:
        raise RuntimeError("Lifecycle package self-test accepted a tampered payload")

    traversal_archive = scratch / "traversal-package.zip"
    with zipfile.ZipFile(traversal_archive, "w", compression=zipfile.ZIP_DEFLATED) as package:
        package.writestr("../escape.txt", b"must not be extracted")
    try:
        _extract_package(traversal_archive, scratch / "traversal-extracted")
    except RuntimeError as exc:
        if "unsafe member path" not in str(exc):
            raise
    else:
        raise RuntimeError("Lifecycle package self-test accepted a path traversal")
    if (scratch / "escape.txt").exists():
        raise RuntimeError("Lifecycle package self-test wrote outside its extraction root")


def run_gateway_self_test():
    import httpx

    from sentinel.windows_sensor import sensor_headers

    with tempfile.TemporaryDirectory(prefix="kg-remote-lifecycle-gateway-") as directory:
        _archive_self_test(Path(directory))
        with LifecycleGateway(Path(directory)) as gateway:
            if gateway.server.server_address[0] != "127.0.0.1":
                raise RuntimeError("Lifecycle gateway must bind only to loopback")
            with httpx.Client(
                verify=str(gateway.ca_path),
                timeout=5,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                enrollment = client.post(
                    gateway.api_url + "/api/sensors/enroll",
                    json={
                        "token": gateway.enrollment_token,
                        "sensor_id": SENSOR_ID,
                        "asset_id": ASSET_ID,
                    },
                )
                if enrollment.status_code != 200:
                    raise RuntimeError("Lifecycle gateway rejected a valid one-use enrollment")
                paired = enrollment.json()
                if paired.get("asset_ids") != [ASSET_ID] or paired.get("sensor_id") != SENSOR_ID:
                    raise RuntimeError("Lifecycle gateway returned an unexpected asset scope")
                if paired.get("secret") != gateway.sensor_secret:
                    raise RuntimeError("Lifecycle gateway returned an unexpected test key")

                replay = client.post(
                    gateway.api_url + "/api/sensors/enroll",
                    json={
                        "token": gateway.enrollment_token,
                        "sensor_id": SENSOR_ID,
                        "asset_id": ASSET_ID,
                    },
                )
                if replay.status_code != 401:
                    raise RuntimeError("Lifecycle gateway accepted a reused pairing token")

                body = b"{}"
                signed = sensor_headers(SENSOR_ID, gateway.sensor_secret, body)
                heartbeat = client.post(gateway.api_url + "/api/sensors/heartbeat", content=body, headers=signed)
                if heartbeat.status_code != 200 or heartbeat.json().get("status") != "ok":
                    raise RuntimeError("Lifecycle gateway rejected a valid signed heartbeat")

                replayed_nonce = client.post(
                    gateway.api_url + "/api/sensors/heartbeat", content=body, headers=signed
                )
                if replayed_nonce.status_code != 401:
                    raise RuntimeError("Lifecycle gateway accepted a replayed heartbeat nonce")
                if gateway.heartbeats != 1:
                    raise RuntimeError("Lifecycle gateway heartbeat counter did not match accepted requests")
    print("KG_REMOTE_SENSOR_GATEWAY_OK")


def _require_hosted_runner(package_path: Path):
    if (
        os.name != "nt"
        or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("KG_REMOTE_SENSOR_CI") != "1"
        or os.environ.get("GITHUB_WORKFLOW") != WORKFLOW_NAME
        or not os.environ.get("RUNNER_TEMP")
        or not os.environ.get("GITHUB_WORKSPACE")
    ):
        raise RuntimeError("Lifecycle qualification is restricted to the opted-in hosted Windows Actions runner")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Hosted lifecycle runner requires administrator rights")
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    package = package_path.resolve(strict=True)
    try:
        package.relative_to(workspace)
    except ValueError as exc:
        raise RuntimeError("Sensor package must be built inside the current workflow checkout") from exc
    if not package.is_file() or package.stat().st_size < 5 * 1024 * 1024:
        raise RuntimeError("Built remote sensor archive is missing or unexpectedly small")
    program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    _require_path_absent(program_data / "KingsGuardRemoteSensor", "KingsGuard remote sensor data")
    _require_path_absent(
        program_files / "KingsGuard" / "RemoteSensor",
        "KingsGuard remote sensor installation",
    )
    if _service_exists():
        raise RuntimeError("Runner already has the KingsGuard remote sensor service; refusing to replace it")
    return Path(os.environ["RUNNER_TEMP"]).resolve(), program_data, program_files


def _require_path_absent(path: Path, label: str):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise RuntimeError(f"Runner already contains {label}; refusing to overwrite it")


def _cleanup_exception_types():
    import pywintypes

    return (OSError, RuntimeError, subprocess.SubprocessError, pywintypes.error)


def _service_exists():
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    service = None
    try:
        try:
            service = win32service.OpenService(
                manager, SERVICE_NAME, win32service.SERVICE_QUERY_STATUS
            )
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:
                return False
            raise
        return True
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def _service_state():
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    service = None
    try:
        try:
            service = win32service.OpenService(
                manager, SERVICE_NAME, win32service.SERVICE_QUERY_STATUS
            )
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:
                return None
            raise
        return win32service.QueryServiceStatus(service)[1]
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)


def _wait_service_state(expected, timeout=45):
    import win32service

    expected_name = "running" if expected == win32service.SERVICE_RUNNING else "stopped"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _service_state() == expected:
            return
        time.sleep(0.25)
    raise RuntimeError(f"Remote sensor Windows service did not reach {expected_name} state")


def _stop_service():
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    service = None
    try:
        try:
            service = win32service.OpenService(
                manager,
                SERVICE_NAME,
                win32service.SERVICE_STOP | win32service.SERVICE_QUERY_STATUS,
            )
        except win32service.error as exc:
            if getattr(exc, "winerror", None) == 1060:
                return
            raise
        if win32service.QueryServiceStatus(service)[1] != win32service.SERVICE_STOPPED:
            try:
                win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
            except win32service.error as exc:
                if getattr(exc, "winerror", None) not in {1061, 1062}:
                    raise
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)
    _wait_service_state(win32service.SERVICE_STOPPED)


def _start_service():
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    service = None
    try:
        service = win32service.OpenService(manager, SERVICE_NAME, win32service.SERVICE_START)
        try:
            win32service.StartService(service, None)
        except win32service.error as exc:
            if getattr(exc, "winerror", None) != 1056:
                raise
    finally:
        if service:
            win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)
    _wait_service_state(win32service.SERVICE_RUNNING)


def _wait_collector_status(status_path: Path, expected, timeout=45):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            time.sleep(0.25)
            continue
        if status.get("collector_status") == expected:
            return status
        if status.get("collector_status") == "failed":
            raise RuntimeError("Remote sensor service reported a sanitized failure state")
        time.sleep(0.25)
    raise RuntimeError(f"Remote sensor service did not report collector state {expected}")


def _run_checked(command, *, env=None, timeout=90, label):
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{label} exceeded its {timeout}-second limit") from exc
    if result.returncode:
        output = f"{result.stdout or ''}\n{result.stderr or ''}"
        safe_diagnostic = re.search(
            r"sensor_uninstall_(?:(?:open_scm|open_service|stop_service|delete_service)_(?:winerror_\d{1,5}|stop_timeout|operation_failed)|payload_(?:validate_root|wait_for_agent_exit|inspect_install_tree|remove_install_tree)_[A-Za-z][A-Za-z0-9]{0,63}(?:_hresult_[A-Fa-f0-9]{8})?|failed_[A-Za-z][A-Za-z0-9]{0,63})",
            output,
        )
        if safe_diagnostic:
            suffix = f" ({safe_diagnostic.group(0)})"
        else:
            markers = re.findall(r"KG_SENSOR_UNINSTALL_(?:SERVICE_REMOVED|FILES_REMOVED)", output)
            suffix = f" (last stage {markers[-1]})" if markers else ""
        raise RuntimeError(f"{label} failed with exit code {result.returncode}{suffix}")
    return result


def _extract_package(archive: Path, destination: Path):
    required = {
        "Install-KingsGuardSensor.ps1",
        "Uninstall-KingsGuardSensor.ps1",
        "SHA256SUMS.txt",
        "payload/KingsGuardSensor/KingsGuardSensor.exe",
    }
    with zipfile.ZipFile(archive) as package:
        entries = {}
        windows_names = set()
        total_size = 0
        for member in package.infolist():
            raw_name = member.filename
            name = raw_name.replace("\\", "/")
            path = PurePosixPath(name.rstrip("/") if member.is_dir() else name)
            if (
                path.is_absolute()
                or not path.parts
                or any(part in {"", ".", ".."} for part in name.rstrip("/").split("/"))
                or ":" in name
                or any(part.endswith((".", " ")) for part in path.parts)
                or any(re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", part, re.I) for part in path.parts)
            ):
                raise RuntimeError("Sensor archive contains an unsafe member path")
            normalized_name = path.as_posix()
            if normalized_name in entries or normalized_name.casefold() in windows_names:
                raise RuntimeError("Sensor archive contains duplicate member paths")
            windows_names.add(normalized_name.casefold())
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise RuntimeError("Sensor archive contains a symbolic link")
            entries[normalized_name] = member
            if not member.is_dir():
                total_size += member.file_size
        file_names = {name for name, member in entries.items() if not member.is_dir()}
        if not required.issubset(file_names) or total_size > 250 * 1024 * 1024 or len(file_names) > 10_000:
            raise RuntimeError("Sensor archive contents are incomplete or exceed the lifecycle test limit")

        manifest = package.read("SHA256SUMS.txt").decode("ascii")
        expected_hashes = {}
        for line in manifest.splitlines():
            match = re.fullmatch(r"([a-f0-9]{64}) \*(.+)", line)
            if not match:
                raise RuntimeError("Sensor archive checksum manifest is malformed")
            checksum, listed_name = match.groups()
            normalized_name = PurePosixPath(listed_name.replace("\\", "/")).as_posix()
            if normalized_name in expected_hashes:
                raise RuntimeError("Sensor archive checksum manifest contains duplicate paths")
            expected_hashes[normalized_name] = checksum
        if set(expected_hashes) != file_names - {"SHA256SUMS.txt"}:
            raise RuntimeError("Sensor archive checksum manifest does not cover the archive contents")
        for name, checksum in expected_hashes.items():
            digest = hashlib.sha256()
            with package.open(entries[name]) as source:
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
            digest = digest.hexdigest()
            if not hmac.compare_digest(digest, checksum):
                raise RuntimeError("Sensor archive checksum verification failed")

        for name, member in entries.items():
            target = destination.joinpath(*PurePosixPath(name).parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with package.open(member) as source, target.open("xb") as output:
                while chunk := source.read(1024 * 1024):
                    output.write(chunk)
    return destination


def _read_registry_service_command():
    import winreg

    key_path = f"SYSTEM\\CurrentControlSet\\Services\\{SERVICE_NAME}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
        return winreg.QueryValueEx(key, "ImagePath")[0]


def _wait_heartbeat(gateway, count, status_path):
    try:
        gateway.wait_for_heartbeats(count)
    except RuntimeError as exc:
        status_detail = "unavailable"
        try:
            status = json.loads(Path(status_path).read_text(encoding="utf-8"))
            raw_health = status.get("collector_health")
            safe_health = {}
            if isinstance(raw_health, dict):
                health_status = raw_health.get("status")
                if isinstance(health_status, str) and health_status in {
                    "starting", "running", "stopping", "stopped", "failed"
                }:
                    safe_health["status"] = health_status
                phase = raw_health.get("phase")
                if isinstance(phase, str) and phase in {
                    "process_started", "entrypoint", "initializing", "heartbeat_pending", "collecting",
                    "retry_wait", "running",
                }:
                    safe_health["phase"] = phase
                process_alive = raw_health.get("process_alive")
                if isinstance(process_alive, bool):
                    safe_health["process_alive"] = process_alive
                exit_code = raw_health.get("process_exit_code")
                if isinstance(exit_code, int) and not isinstance(exit_code, bool) and -(2**31) <= exit_code <= 2**32 - 1:
                    safe_health["process_exit_code"] = exit_code
                stderr_category = raw_health.get("stderr_category")
                if isinstance(stderr_category, str) and stderr_category in {
                    "runtime_loader", "missing_module", "access_denied", "tls_error", "argument_error",
                    "python_exception", "stderr_output",
                }:
                    safe_health["stderr_category"] = stderr_category
                exception_type = raw_health.get("stderr_exception_type")
                if isinstance(exception_type, str) and exception_type in {
                    "AttributeError", "ConnectionError", "FileNotFoundError", "ImportError", "IndexError",
                    "KeyError", "MemoryError", "ModuleNotFoundError", "NameError", "NotImplementedError",
                    "OSError", "PermissionError", "RuntimeError", "SSL.Error", "SystemError", "SystemExit",
                    "TimeoutError", "TypeError", "ValueError", "pywintypes.error", "win32service.error",
                }:
                    safe_health["stderr_exception_type"] = exception_type
                source_file = raw_health.get("stderr_source_file")
                if isinstance(source_file, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,80}\.py", source_file):
                    safe_health["stderr_source_file"] = source_file
                source_line = raw_health.get("stderr_source_line")
                if isinstance(source_line, int) and not isinstance(source_line, bool) and 1 <= source_line <= 100_000:
                    safe_health["stderr_source_line"] = source_line
                send_error = raw_health.get("last_send_error")
                if "last_send_error" in raw_health and (
                    send_error is None
                    or isinstance(send_error, str)
                    and re.fullmatch(r"[a-z0-9_]{1,80}", send_error)
                ):
                    safe_health["last_send_error"] = send_error
                outbox_error = raw_health.get("outbox_error")
                if "outbox_error" in raw_health and (
                    outbox_error is None
                    or isinstance(outbox_error, str)
                    and outbox_error in {"spool_full", "spool_corrupt", "spool_error"}
                ):
                    safe_health["outbox_error"] = outbox_error
            collector_status = status.get("collector_status")
            if not isinstance(collector_status, str) or collector_status not in {
                "starting", "running", "restarting", "stopped", "failed"
            }:
                collector_status = None
            collector_error = status.get("error")
            if not isinstance(collector_error, str) or collector_error not in {
                "config_invalid", "credential_unavailable", "collector_start_failed", "collector_exited"
            }:
                collector_error = None
            status_detail = json.dumps(
                {
                    "collector_status": collector_status,
                    "error": collector_error,
                    "collector_health": safe_health,
                },
                separators=(",", ":"),
            )
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
        raise RuntimeError(f"{exc}; collector status: {status_detail}") from None


def run_lifecycle(package_path: Path):
    runner_temp, program_data, program_files = _require_hosted_runner(package_path)
    scratch_context = tempfile.TemporaryDirectory(prefix="kg-remote-sensor-ci-", dir=runner_temp)
    scratch = Path(scratch_context.name)
    install_root = program_files / "KingsGuard" / "RemoteSensor"
    data_root = program_data / "KingsGuardRemoteSensor"
    extracted = _extract_package(package_path, scratch / "package")
    agent = extracted / "payload" / "KingsGuardSensor" / "KingsGuardSensor.exe"
    install_script = extracted / "Install-KingsGuardSensor.ps1"
    uninstall_script = extracted / "Uninstall-KingsGuardSensor.ps1"
    status_path = data_root / "status" / "service-status.json"
    config_path = data_root / "control" / "sensor.json"
    service_installed_or_attempted = False
    workflow_env = os.environ.copy()
    workflow_env.pop("SENTINEL_SENSOR_SECRET", None)
    workflow_env.pop("SENTINEL_SENSOR_ENROLLMENT_TOKEN", None)

    try:
        with LifecycleGateway(scratch) as gateway:
            pair_env = workflow_env.copy()
            pair_env["SENTINEL_SENSOR_ENROLLMENT_TOKEN"] = gateway.enrollment_token
            service_installed_or_attempted = True
            _run_checked(
                [
                    str(agent),
                    "--remote-sensor-service",
                    "--install",
                    "--api-url",
                    gateway.api_url,
                    "--sensor-id",
                    SENSOR_ID,
                    "--asset-id",
                    ASSET_ID,
                    "--channel",
                    "System",
                    "--ca-bundle",
                    str(gateway.ca_path),
                ],
                env=pair_env,
                label="First one-use HTTPS enrollment and service install",
            )
            pair_env.pop("SENTINEL_SENSOR_ENROLLMENT_TOKEN", None)
            _wait_service_state(_service_running_constant())
            status = _wait_collector_status(status_path, "running")
            if status.get("sensor_id") != SENSOR_ID or status.get("asset_id") != ASSET_ID:
                raise RuntimeError("Remote service status is not restricted to the paired test asset")
            _wait_heartbeat(gateway, 1, status_path)
            raw_config = config_path.read_text(encoding="utf-8")
            if gateway.sensor_secret in raw_config or gateway.enrollment_token in raw_config:
                raise RuntimeError("Remote sensor config contains a plaintext test credential")

            _stop_service()
            _wait_collector_status(status_path, "stopped")
            heartbeat_count = gateway.heartbeats
            _start_service()
            _wait_collector_status(status_path, "running")
            _wait_heartbeat(gateway, heartbeat_count + 1, status_path)

            update_env = workflow_env.copy()
            _run_checked(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(install_script),
                ],
                env=update_env,
                label="Same-version remote sensor package update",
            )
            if not install_root.is_dir():
                raise RuntimeError("Package update did not install the service under Program Files")
            command = _read_registry_service_command()
            installed_agent = install_root / "versions" / "0.1.0" / "KingsGuardSensor.exe"
            if str(installed_agent).casefold() not in str(command).casefold():
                raise RuntimeError("Updated service is not bound to the Program Files sensor runtime")
            updated_config = json.loads(config_path.read_text(encoding="utf-8"))
            if updated_config.get("generation") != 1 or updated_config.get("asset_id") != ASSET_ID:
                raise RuntimeError("Package update changed the authorized sensor scope or generation")
            _wait_heartbeat(gateway, gateway.heartbeats + 1, status_path)

            _run_checked(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(uninstall_script),
                ],
                env=workflow_env,
                label="Remote sensor uninstall with default data retention",
            )
            _wait_service_removed()
            if install_root.exists():
                raise RuntimeError("Remote sensor uninstall left Program Files payload behind")
            if not config_path.is_file():
                raise RuntimeError("Default uninstall did not retain the encrypted sensor configuration")

            _run_checked(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(install_script),
                ],
                env=workflow_env,
                label="Reinstall from retained sensor configuration",
            )
            _wait_service_state(_service_running_constant())
            _wait_collector_status(status_path, "running")
            _wait_heartbeat(gateway, gateway.heartbeats + 1, status_path)

            _run_checked(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(uninstall_script),
                ],
                env=workflow_env,
                label="Final remote sensor uninstall",
            )
            _wait_service_removed()
            if install_root.exists():
                raise RuntimeError("Final uninstall left Program Files payload behind")

        _run_checked(
            [str(agent), "--remote-sensor-service", "--uninstall", "--purge-local-data"],
            env=workflow_env,
            label="Remove retained lifecycle test state",
        )
        if data_root.exists():
            raise RuntimeError("Lifecycle test left KingsGuard remote sensor data on the hosted runner")
        service_installed_or_attempted = False
    finally:
        if service_installed_or_attempted:
            cleanup_errors = []
            try:
                _stop_service()
            except _cleanup_exception_types() as exc:
                cleanup_errors.append(type(exc).__name__)
            try:
                _run_checked(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(uninstall_script),
                    ],
                    env=workflow_env,
                    label="Best-effort hosted runner cleanup",
                )
            except _cleanup_exception_types() as exc:
                cleanup_errors.append(type(exc).__name__)
            try:
                _run_checked(
                    [str(agent), "--remote-sensor-service", "--uninstall", "--purge-local-data"],
                    env=workflow_env,
                    label="Best-effort hosted runner data cleanup",
                )
            except _cleanup_exception_types() as exc:
                cleanup_errors.append(type(exc).__name__)
            if cleanup_errors:
                print("Best-effort cleanup incomplete; hosted runner will be discarded.", file=sys.stderr)
        scratch_context.cleanup()
    print("KG_REMOTE_SENSOR_LIFECYCLE_OK")


def _service_running_constant():
    import win32service

    return win32service.SERVICE_RUNNING


def _wait_service_removed(timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _service_exists():
            return
        time.sleep(0.25)
    raise RuntimeError("Remote sensor service remained registered after uninstall")


def main():
    parser = argparse.ArgumentParser(description="KingsGuard remote sensor test gateway and lifecycle qualifier")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--self-test", action="store_true", help="Run the loopback-only TLS and HMAC gateway checks")
    modes.add_argument("--run", action="store_true", help="Run the hosted-only Windows service lifecycle qualification")
    parser.add_argument("--package-path", type=Path, help="Built remote sensor ZIP inside the workflow checkout")
    args = parser.parse_args()
    try:
        if args.self_test:
            run_gateway_self_test()
        else:
            if args.package_path is None:
                parser.error("--run requires --package-path")
            run_lifecycle(args.package_path)
    except Exception as exc:
        message = str(exc)
        if args.run and any(secret in message for secret in os.environ.values() if len(secret) >= 40):
            message = "Hosted remote sensor lifecycle qualification failed without safe diagnostic detail"
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

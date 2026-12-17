"""Opt-in local packet capture through the Windows Packet Monitor API."""

import json
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .pktmon_capture import PacketMonitorSession

PKTMON_INTERFACE = {"id": "all", "name": "All local adapters on this Windows PC"}
LOCAL_API_URL = os.environ.get("SENTINEL_LOCAL_API_URL", "http://127.0.0.1:8000")
CHILD_ENV_ALLOWLIST = frozenset(
    {"path", "systemroot", "windir", "temp", "tmp", "localappdata", "appdata", "programdata", "userprofile"}
)


def child_process_environment():
    """Pass only OS/runtime essentials to the fixed local sensor process."""
    return {key: value for key, value in os.environ.items() if key.casefold() in CHILD_ENV_ALLOWLIST}


@dataclass
class NetworkRun:
    sensor_id: str
    asset_id: str
    interface_id: str
    interface_name: str
    started_at: str
    process: subprocess.Popen
    status: str = "starting"
    packets_seen: int = 0
    events_forwarded: int = 0
    events_coalesced: int = 0
    dropped: int = 0
    frames_dropped: int = 0
    events_queued: int = 0
    events_dropped: int = 0
    events_pending_at_stop: int = 0
    send_attempts: int = 0
    send_failures: int = 0
    last_send_error: str | None = None
    driver_missed: int = 0
    reader_queue_depth: int = 0
    reader_queue_high_water: int = 0
    reader_queue_capacity: int = 0
    callback_samples: int = 0
    callback_max_us: int = 0
    stopping: bool = False
    error: str | None = None
    lock: threading.RLock = field(default_factory=threading.RLock)


class NetworkCaptureManager:
    """Manage the fixed Python sensor for an approved local Packet Monitor session."""

    def __init__(self, project_root=None, python_executable=None):
        runtime_data = os.environ.get("SENTINEL_RUNTIME_DATA_DIR")
        source_root = Path(__file__).resolve().parents[2]
        self.project_root = Path(project_root or runtime_data or source_root)
        self.backend_dir = self.project_root / "backend"
        if not self.backend_dir.is_dir():
            self.backend_dir = self.project_root
        self.log_dir = (
            Path(runtime_data) / "network-runs" if runtime_data else self.project_root / ".local" / "network-runs"
        )
        self.python_executable = python_executable or sys.executable
        self._lock = threading.RLock()
        self._runs: dict[str, NetworkRun] = {}
        self._interface_cache: tuple[float, list[dict]] | None = None

    def list_interfaces(self):
        current = time.monotonic()
        with self._lock:
            if self._interface_cache and current - self._interface_cache[0] < 5:
                return list(self._interface_cache[1])
        PacketMonitorSession.probe()
        interfaces = [dict(PKTMON_INTERFACE)]
        with self._lock:
            self._interface_cache = (time.monotonic(), list(interfaces))
        return interfaces

    def _snapshot(self, run):
        with run.lock:
            if run.process.poll() is not None and run.status not in {"failed", "stopped"}:
                run.status = "stopped"
            return {
                "sensor_id": run.sensor_id,
                "asset_id": run.asset_id,
                "interface_id": run.interface_id,
                "interface_name": run.interface_name,
                "status": "stopping" if run.stopping and run.status in {"starting", "running"} else run.status,
                "started_at": run.started_at,
                "packets_seen": run.packets_seen,
                "events_forwarded": run.events_forwarded,
                "events_coalesced": run.events_coalesced,
                "dropped": run.dropped,
                "frames_dropped": run.frames_dropped,
                "events_queued": run.events_queued,
                "events_dropped": run.events_dropped,
                "events_pending_at_stop": run.events_pending_at_stop,
                "send_attempts": run.send_attempts,
                "send_failures": run.send_failures,
                "last_send_error": run.last_send_error,
                "driver_missed": run.driver_missed,
                "reader_queue_depth": run.reader_queue_depth,
                "reader_queue_high_water": run.reader_queue_high_water,
                "reader_queue_capacity": run.reader_queue_capacity,
                "callback_samples": run.callback_samples,
                "callback_max_us": run.callback_max_us,
                "error": run.error,
                "exit_code": run.process.poll(),
            }

    def status(self, sensor_id):
        with self._lock:
            run = self._runs.get(sensor_id)
            return self._snapshot(run) if run else None

    def status_all(self):
        with self._lock:
            return {sensor_id: self._snapshot(run) for sensor_id, run in self._runs.items()}

    def _watch(self, run):
        allowed_status = {"starting", "running", "stopping", "stopped", "failed"}
        try:
            for line in run.process.stdout:
                if len(line) > 4096:
                    continue
                try:
                    message = json.loads(line)
                except (TypeError, json.JSONDecodeError):
                    continue
                if not isinstance(message, dict):
                    continue
                with run.lock:
                    if message.get("status") in allowed_status:
                        run.status = message["status"]
                    for key in (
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
                    ):
                        value = message.get(key)
                        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**12:
                            setattr(run, key, value)
                    last_send_error = message.get("last_send_error")
                    if isinstance(last_send_error, str) and re.fullmatch(r"[a-z0-9_]{1,80}", last_send_error):
                        run.last_send_error = last_send_error
                    error = message.get("error")
                    if isinstance(error, str) and len(error) <= 240:
                        run.error = error
        except (OSError, ValueError):
            pass

    def start(self, sensor_id, asset_id, secret, interface_id, interface_name):
        if os.name != "nt":
            raise RuntimeError("Built-in packet capture is available only on the Windows development server")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", sensor_id) or not re.fullmatch(
            r"[a-zA-Z0-9_.:@-]{1,120}", asset_id
        ):
            raise ValueError("Sensor and asset IDs contain unsupported characters")
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError("Sensor signing secret is invalid")
        if interface_id != PKTMON_INTERFACE["id"] or interface_name != PKTMON_INTERFACE["name"]:
            raise ValueError("Select the built-in all-adapters capture source")
        if not self._interface_cache or time.monotonic() - self._interface_cache[0] >= 5:
            self.list_interfaces()
        with self._lock:
            current = self._runs.get(sensor_id)
            if current and current.process.poll() is None:
                raise RuntimeError("This sensor already has a local capture running")
            for run in self._runs.values():
                if run.asset_id == asset_id and run.process.poll() is None:
                    raise RuntimeError("A local sensor is already running for this asset")
            self.log_dir.mkdir(parents=True, exist_ok=True)
            args = [self.python_executable]
            if getattr(sys, "frozen", False):
                args.append("--network-sensor")
            else:
                args.extend(("-m", "sentinel.network_sensor"))
            args.extend(
                [
                    "--api-url",
                    LOCAL_API_URL,
                    "--sensor-id",
                    sensor_id,
                    "--asset-id",
                    asset_id,
                    "--interface-id",
                    interface_id,
                    "--stop-on-stdin-close",
                ]
            )
            environment = child_process_environment()
            environment["SENTINEL_SENSOR_SECRET"] = secret
            log_path = self.log_dir / f"{sensor_id}.log"
            with log_path.open("ab") as output:
                process = subprocess.Popen(
                    args,
                    cwd=self.backend_dir,
                    env=environment,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=output,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    shell=False,
                    close_fds=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            run = NetworkRun(
                sensor_id=sensor_id,
                asset_id=asset_id,
                interface_id=interface_id,
                interface_name=interface_name,
                started_at=datetime.now(timezone.utc).isoformat(),
                process=process,
            )
            self._runs[sensor_id] = run
            threading.Thread(target=self._watch, args=(run,), daemon=True, name=f"kg-net-status-{sensor_id}").start()
            return self._snapshot(run)

    def stop(self, sensor_id):
        with self._lock:
            run = self._runs.get(sensor_id)
            if run is None:
                return None
            if run.process.poll() is None and not run.stopping:
                run.stopping = True
                try:
                    if run.process.stdin:
                        run.process.stdin.close()
                except (OSError, ValueError):
                    pass
            return self._snapshot(run)

    def shutdown(self, timeout=10):
        with self._lock:
            runs = list(self._runs.values())
            for run in runs:
                self.stop(run.sensor_id)
        deadline = time.monotonic() + timeout
        for run in runs:
            if run.process.poll() is not None:
                continue
            try:
                run.process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                run.process.terminate()
                try:
                    run.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    run.process.kill()


network_capture_manager = NetworkCaptureManager()

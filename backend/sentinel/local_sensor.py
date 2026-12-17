"""Narrow process manager for the local, explicitly approved Windows sensor."""

import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_CHANNELS = (
    "Security",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
)
SENSOR_ID = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")
ASSET_ID = re.compile(r"^[a-zA-Z0-9_.:@-]{1,120}$")
LOCAL_API_URL = os.environ.get("SENTINEL_LOCAL_API_URL", "http://127.0.0.1:8000")
POLL_SECONDS = 10


@dataclass
class LocalRun:
    sensor_id: str
    asset_id: str
    channels: tuple[str, ...]
    include_firewall_log: bool
    started_at: str
    process: subprocess.Popen
    stopping: bool = False


class LocalSensorManager:
    """Launch only sentinel.windows_sensor with a fixed, validated argument set."""

    def __init__(self, project_root=None, python_executable=None):
        runtime_data = os.environ.get("SENTINEL_RUNTIME_DATA_DIR")
        source_root = Path(__file__).resolve().parents[2]
        self.project_root = Path(project_root or runtime_data or source_root)
        self.backend_dir = self.project_root / "backend"
        if not self.backend_dir.is_dir():
            self.backend_dir = self.project_root
        self.log_dir = (
            Path(runtime_data) / "sensor-runs" if runtime_data else self.project_root / ".local" / "sensor-runs"
        )
        self.python_executable = python_executable or sys.executable
        self._lock = threading.RLock()
        self._runs: dict[str, LocalRun] = {}

    def _status(self, run):
        exit_code = run.process.poll()
        if exit_code is not None and run.process.stdin and not run.process.stdin.closed:
            run.process.stdin.close()
        if exit_code is not None:
            status = "stopped"
        else:
            status = "stopping" if run.stopping else "running"
        return {
            "sensor_id": run.sensor_id,
            "asset_id": run.asset_id,
            "status": status,
            "started_at": run.started_at,
            "channels": list(run.channels),
            "include_firewall_log": run.include_firewall_log,
            "exit_code": exit_code,
        }

    def status(self, sensor_id):
        with self._lock:
            run = self._runs.get(sensor_id)
            return self._status(run) if run else None

    def status_all(self):
        with self._lock:
            return {sensor_id: self._status(run) for sensor_id, run in self._runs.items()}

    def start(self, sensor_id, asset_id, secret, channels, include_firewall_log=False):
        if os.name != "nt":
            raise RuntimeError("Local sensor launch is available only on Windows")
        if not SENSOR_ID.fullmatch(sensor_id) or not ASSET_ID.fullmatch(asset_id):
            raise ValueError("Sensor and asset IDs contain unsupported characters")
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError("Sensor signing secret is invalid")
        if (
            not isinstance(channels, (list, tuple))
            or len(set(channels)) != len(channels)
            or any(channel not in ALLOWED_CHANNELS for channel in channels)
            or not channels
            and not include_firewall_log
        ):
            raise ValueError("Select supported channels or the existing firewall log")

        with self._lock:
            current = self._runs.get(sensor_id)
            if current and current.process.poll() is None:
                raise RuntimeError("This local sensor is already running")
            for run in self._runs.values():
                if run.asset_id == asset_id and run.process.poll() is None:
                    raise RuntimeError("A local sensor is already running for this asset")

            self.log_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.log_dir / f"{sensor_id}.log"
            arguments = [self.python_executable]
            if getattr(sys, "frozen", False):
                arguments.append("--windows-sensor")
            else:
                arguments.extend(("-m", "sentinel.windows_sensor"))
            arguments.extend(
                [
                    "--api-url",
                    LOCAL_API_URL,
                    "--sensor-id",
                    sensor_id,
                    "--asset-id",
                    asset_id,
                    "--poll-seconds",
                    str(POLL_SECONDS),
                    "--stop-on-stdin-close",
                ]
            )
            for channel in channels:
                arguments.extend(("--channel", channel))
            if include_firewall_log:
                arguments.append("--include-firewall-log")
            allowed_environment = {
                "path",
                "systemroot",
                "windir",
                "temp",
                "tmp",
                "localappdata",
                "appdata",
                "programdata",
                "userprofile",
            }
            environment = {key: value for key, value in os.environ.items() if key.casefold() in allowed_environment}
            environment["SENTINEL_SENSOR_SECRET"] = secret
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            with log_path.open("ab") as output:
                process = subprocess.Popen(
                    arguments,
                    cwd=self.backend_dir,
                    env=environment,
                    stdin=subprocess.PIPE,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    shell=False,
                    close_fds=True,
                    creationflags=creation_flags,
                )
            run = LocalRun(
                sensor_id=sensor_id,
                asset_id=asset_id,
                channels=tuple(channels),
                include_firewall_log=bool(include_firewall_log),
                started_at=datetime.now(timezone.utc).isoformat(),
                process=process,
            )
            self._runs[sensor_id] = run
            return self._status(run)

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
            return self._status(run)

    def stop_all(self):
        with self._lock:
            for sensor_id in self._runs:
                self.stop(sensor_id)

    def shutdown(self, timeout=8):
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


local_sensor_manager = LocalSensorManager()

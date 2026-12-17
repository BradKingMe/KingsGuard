import subprocess
from io import BytesIO
from threading import Event
from types import SimpleNamespace

import pytest
from conftest import signin

from sentinel import api, local_sensor
from sentinel.local_sensor import LocalSensorManager

SECRET = "local-sensor-test-secret-that-is-not-an-argv-value"


def test_local_runner_uses_fixed_args_keeps_secret_out_of_argv_and_closes_parent_pipe(monkeypatch, tmp_path):
    (tmp_path / "backend").mkdir()
    manager = LocalSensorManager(project_root=tmp_path, python_executable="python-test.exe")
    monkeypatch.setattr(local_sensor.os, "name", "nt")
    captured = {}

    class ParentPipe:
        closed = False

        def close(self):
            self.closed = True

    class FakeProcess:
        pid = 31415
        stdin = ParentPipe()
        exit_code = None

        def poll(self):
            return self.exit_code

    child = FakeProcess()

    def fake_popen(arguments, **kwargs):
        captured["arguments"] = arguments
        captured["kwargs"] = kwargs
        return child

    monkeypatch.setattr(local_sensor.subprocess, "Popen", fake_popen)
    run = manager.start("sensor_1", "windows_pc", SECRET, ["Security", "System"], True)

    assert run["status"] == "running"
    assert captured["arguments"][:3] == ["python-test.exe", "-m", "sentinel.windows_sensor"]
    assert captured["arguments"].count("--channel") == 2
    assert "--include-firewall-log" in captured["arguments"]
    assert "--stop-on-stdin-close" in captured["arguments"]
    assert SECRET not in captured["arguments"]
    assert captured["kwargs"]["env"]["SENTINEL_SENSOR_SECRET"] == SECRET
    assert captured["kwargs"]["stdin"] == subprocess.PIPE
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["cwd"] == tmp_path / "backend"

    stopped = manager.stop("sensor_1")
    assert stopped["status"] == "stopping"
    assert child.stdin.closed
    child.exit_code = 0
    assert manager.status("sensor_1")["status"] == "stopped"


def test_local_runner_rejects_duplicate_sensor_and_asset_processes(monkeypatch, tmp_path):
    manager = LocalSensorManager(project_root=tmp_path, python_executable="python-test.exe")
    monkeypatch.setattr(local_sensor.os, "name", "nt")

    class FakePipe:
        closed = False

        def close(self):
            self.closed = True

    class FakeProcess:
        stdin = FakePipe()

        def poll(self):
            return None

    monkeypatch.setattr(local_sensor.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    manager.start("sensor_1", "windows_pc", SECRET, ["Security"])
    with pytest.raises(RuntimeError, match="already running"):
        manager.start("sensor_1", "windows_pc", SECRET, ["System"])
    with pytest.raises(RuntimeError, match="already running"):
        manager.start("sensor_2", "windows_pc", SECRET, ["System"])


def test_local_runner_stops_when_parent_closes_its_input_pipe(monkeypatch):
    from sentinel import windows_sensor

    stop_event = Event()
    monkeypatch.setattr(windows_sensor.sys, "stdin", SimpleNamespace(buffer=BytesIO(b"")))
    windows_sensor._watch_parent_pipe(stop_event)
    assert stop_event.is_set()


def test_local_sensor_api_availability_requires_windows_development_and_loopback(monkeypatch):
    monkeypatch.setattr(api.os, "name", "nt")
    monkeypatch.setattr(api, "settings", lambda: SimpleNamespace(environment="development"))
    request = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
    assert api.local_sensor_availability(request) == (True, None)

    request.client.host = "192.0.2.20"
    assert api.local_sensor_availability(request)[0] is False
    monkeypatch.setattr(api.os, "name", "posix")
    request.client.host = "127.0.0.1"
    assert api.local_sensor_availability(request)[0] is False


def test_local_sensor_api_is_admin_only_and_uses_enrolled_asset_scope(harness, monkeypatch):
    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    asset = client.post(
        "/api/assets", headers=headers, json={"id": "local-endpoint", "kind": "endpoint", "authorized": True}
    )
    assert asset.status_code == 201
    enrollment = client.post(
        "/api/sensors", headers=headers, json={"id": "local-sensor", "asset_ids": ["local-endpoint"]}
    )
    assert enrollment.status_code == 201
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    calls = {}

    def start(sensor_id, asset_id, secret, channels, firewall_log):
        calls.update(
            {
                "sensor_id": sensor_id,
                "asset_id": asset_id,
                "secret": secret,
                "channels": channels,
                "firewall_log": firewall_log,
            }
        )
        return {"sensor_id": sensor_id, "asset_id": asset_id, "status": "running"}

    monkeypatch.setattr(api.local_sensor_manager, "start", start)
    body = {"channels": ["Security", "System"], "include_firewall_log": True, "confirmed_local_asset": True}
    started = client.post("/api/sensors/local-sensor/local/start", headers=headers, json=body)
    assert started.status_code == 202, started.text
    assert started.json()["run"]["status"] == "running"
    assert enrollment.json()["secret"] == calls["secret"]
    assert enrollment.json()["secret"] not in started.text
    assert calls["asset_id"] == "local-endpoint"
    assert calls["channels"] == ["Security", "System"]
    assert calls["firewall_log"] is True

    monkeypatch.setattr(api.local_sensor_manager, "stop", lambda _sensor_id: {"status": "stopping"})
    stopped = client.post("/api/sensors/local-sensor/local/stop", headers=headers)
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopping"

    signin(client, "analyst")
    denied = client.post("/api/sensors/local-sensor/local/start", headers=headers, json=body)
    assert denied.status_code == 403


def test_local_sensor_api_rejects_remote_or_unsupported_server_and_multi_asset_scopes(harness, monkeypatch):
    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    for asset_id in ("local-a", "local-b"):
        response = client.post("/api/assets", headers=headers, json={"id": asset_id, "authorized": True})
        assert response.status_code == 201
    enrollment = client.post(
        "/api/sensors", headers=headers, json={"id": "two-host-sensor", "asset_ids": ["local-a", "local-b"]}
    )
    assert enrollment.status_code == 201
    body = {"channels": ["Security"], "confirmed_local_asset": True}

    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (False, "Not available here"))
    denied = client.post("/api/sensors/two-host-sensor/local/start", headers=headers, json=body)
    assert denied.status_code == 403

    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    unsupported_scope = client.post("/api/sensors/two-host-sensor/local/start", headers=headers, json=body)
    assert unsupported_scope.status_code == 422

import base64
import io
import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel import windows_sensor_service as service

SECRET = "windows-service-sensor-signing-secret-value"
PROTECTED = base64.b64encode(b"protected sensor secret bytes" * 3).decode("ascii")


def config(**changes):
    values = {
        "version": 1,
        "generation": 1,
        "mode": "events",
        "api_url": "http://127.0.0.1:43827",
        "sensor_id": "sensor_local",
        "asset_id": "windows_local",
        "protected_secret": PROTECTED,
        "channels": ["System", "Microsoft-Windows-Sysmon/Operational"],
        "include_firewall_log": False,
        "interface_id": None,
    }
    values.update(changes)
    return values


def test_config_accepts_only_loopback_sources_and_typed_sensor_modes():
    parsed = service.SensorServiceConfig.model_validate(config())
    assert parsed.mode == "events"
    assert parsed.channels == ["System", "Microsoft-Windows-Sysmon/Operational"]

    network = service.SensorServiceConfig.model_validate(
        config(
            mode="network",
            channels=[],
            interface_id=service.PKTMON_INTERFACE["id"],
        )
    )
    assert network.interface_id == service.PKTMON_INTERFACE["id"]

    rejected = [
        config(api_url="http://192.0.2.10:43827"),
        config(api_url="http://127.0.0.1:43827/other"),
        config(channels=["Security", "C:\\arbitrary\\command"]),
        config(mode="network", channels=[], interface_id="all-stack-layers"),
        config(command="powershell.exe"),
        config(mode="events", channels=[], include_firewall_log=False),
    ]
    for value in rejected:
        with pytest.raises(ValueError):
            service.SensorServiceConfig.model_validate(value)


def test_defender_channel_is_allowlisted_and_arbitrary_channels_remain_rejected():
    defender_channel = "Microsoft-Windows-Windows Defender/Operational"
    assert defender_channel in service.ALLOWED_CHANNELS
    assert service.SensorServiceConfig.model_validate(config(channels=[defender_channel])).channels == [
        defender_channel
    ]
    with pytest.raises(ValueError, match="not allowlisted"):
        service.SensorServiceConfig.model_validate(config(channels=["Contoso/Arbitrary"]))
    reader = Path(__file__).resolve().parents[2] / "scripts" / "windows_event_reader.ps1"
    script = reader.read_text(encoding="utf-8")
    assert "Microsoft-Windows-Windows Defender/Operational' = @(1116, 1117, 1118, 1119" in script
    assert "$channel -ne 'Microsoft-Windows-Windows Defender/Operational'" in script


def test_config_write_is_atomic_validated_and_rejects_symlink(tmp_path):
    path = tmp_path / "control" / "sensor-service.json"
    saved = service.write_service_config(path, config())
    assert saved.sensor_id == "sensor_local"
    assert service.read_service_config(path).asset_id == "windows_local"
    assert not path.with_name(path.name + ".tmp").exists()

    malicious = tmp_path / "malicious.json"
    malicious.write_text('{"command":"powershell.exe"}', encoding="utf-8")
    link = path.with_name("link.json")
    try:
        link.symlink_to(malicious)
    except (OSError, NotImplementedError):
        pass
    else:
        with pytest.raises(ValueError, match="regular file"):
            service.read_service_config(link)

    service.clear_service_config(path)
    assert service.read_service_config(path) is None


def test_collector_command_contains_only_fixed_sensor_arguments(tmp_path):
    events = service.SensorServiceConfig.model_validate(config())
    args = service.collector_command(events, tmp_path, "KingsGuardRuntime.exe")
    assert args[:2] == ["KingsGuardRuntime.exe", "--windows-sensor"]
    assert "--channel" in args
    assert "--state-file" in args
    assert SECRET not in args and PROTECTED not in args
    assert not any("powershell" in value.lower() or "--command" in value for value in args)

    network = service.SensorServiceConfig.model_validate(
        config(mode="network", channels=[], interface_id=service.PKTMON_INTERFACE["id"])
    )
    net_args = service.collector_command(network, tmp_path, "KingsGuardRuntime.exe")
    assert net_args[:2] == ["KingsGuardRuntime.exe", "--network-sensor"]
    assert net_args[-1] == "--stop-on-stdin-close"
    assert "--interface-id" in net_args


def test_network_collector_output_is_reduced_to_bounded_diagnostics():
    class Output:
        stdout = io.StringIO(
            '{"status":"running","packets_seen":41,"events_forwarded":7,'
            '"reader_queue_capacity":10000,"last_send_error":"request_timeout",'
            '"outbox_events":17,"outbox_bytes":4096,"outbox_capacity_bytes":67108864,'
            '"outbox_batches":3,"outbox_error":"spool_full",'
            '"secret":"must not be retained","error":"short diagnostic"}\n'
            '{"status":"running","last_send_error":null,"outbox_error":null}\n'
            '{"status":"running","packets_seen":-1,"events_dropped":true}\n'
        )

    metrics = {}
    lock = threading.Lock()
    service._watch_collector_output(Output(), metrics, lock)

    assert service._metrics_snapshot(metrics, lock) == {
        "status": "running",
        "packets_seen": 41,
        "events_forwarded": 7,
        "reader_queue_capacity": 10000,
        "outbox_events": 17,
        "outbox_bytes": 4096,
        "outbox_capacity_bytes": 67108864,
        "outbox_batches": 3,
        "last_send_error": None,
        "outbox_error": None,
        "error": "short diagnostic",
    }


def test_network_service_status_keeps_unreported_metrics_explicit(tmp_path):
    path = tmp_path / "status.json"
    network = service.SensorServiceConfig.model_validate(
        config(mode="network", channels=[], interface_id=service.PKTMON_INTERFACE["id"])
    )

    service._write_status(path, collector_status="waiting_for_api", config=network)

    saved = service.read_service_status(path)
    assert saved["collector_status"] == "waiting_for_api"
    assert saved["metrics"]["packets_seen"] is None
    assert saved["metrics"]["reader_queue_capacity"] is None


def test_event_service_status_keeps_unreported_outbox_metrics_explicit(tmp_path):
    path = tmp_path / "status.json"
    events = service.SensorServiceConfig.model_validate(config())

    service._write_status(path, collector_status="running", config=events)

    saved = service.read_service_status(path)
    assert saved["mode"] == "events"
    assert saved["metrics"]["outbox_events"] is None
    assert saved["metrics"]["outbox_capacity_bytes"] is None
    assert saved["metrics"]["outbox_error"] is None


def test_service_worker_starts_fixed_child_and_stops_when_config_is_cleared(monkeypatch, tmp_path):
    config_path = tmp_path / "control" / "sensor-service.json"
    status_path = tmp_path / "status" / "sensor-service-status.json"
    service.write_service_config(config_path, config())
    monkeypatch.setattr(service, "_api_is_ready", lambda _url: True)
    monkeypatch.setattr(service, "unprotect_sensor_secret", lambda _value: SECRET)
    children = []

    class FakePipe:
        closed = False

        def close(self):
            self.closed = True

    class FakeProcess:
        def __init__(self):
            self.stdin = FakePipe()
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

        def terminate(self):
            self.returncode = 1

        def kill(self):
            self.returncode = 1

    def fake_popen(args, **kwargs):
        child = FakeProcess()
        children.append((args, kwargs, child))
        return child

    monkeypatch.setattr(service.subprocess, "Popen", fake_popen)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "program-data"))
    stop = threading.Event()
    worker = threading.Thread(
        target=service.run_service_worker,
        args=(config_path, status_path, stop),
        kwargs={"poll_seconds": 0.01},
    )
    worker.start()
    deadline = time.monotonic() + 2
    while not children and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(children) == 1
    args, kwargs, child = children[0]
    assert args[1] == "--windows-sensor"
    assert kwargs["shell"] is False
    assert kwargs["env"]["SENTINEL_SENSOR_SECRET"] == SECRET
    assert kwargs["stdin"] is not None
    assert child.stdin.closed is False

    service.clear_service_config(config_path)
    deadline = time.monotonic() + 2
    final_status = None
    while time.monotonic() < deadline:
        final_status = service.read_service_status(status_path)
        if final_status and final_status.get("collector_status") == "stopped":
            break
        time.sleep(0.01)
    assert final_status["sensor_id"] == "sensor_local"
    assert final_status["collector_status"] == "stopped"
    stop.set()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert child.stdin.closed
    assert child.returncode == 0
    assert service.read_service_status(status_path)["collector_status"] == "stopped"


def _fake_scm(monkeypatch, **overrides):
    calls = []
    manager = object()
    service_handle = object()

    class ServiceError(Exception):
        def __init__(self, winerror):
            super().__init__(winerror)
            self.winerror = winerror

    api = SimpleNamespace(
        error=ServiceError,
        SC_MANAGER_CREATE_SERVICE=1,
        SC_MANAGER_CONNECT=2,
        SERVICE_ALL_ACCESS=3,
        SERVICE_WIN32_OWN_PROCESS=4,
        SERVICE_AUTO_START=5,
        SERVICE_ERROR_NORMAL=6,
        SERVICE_NO_CHANGE=7,
        SERVICE_CONFIG_DESCRIPTION=8,
        SERVICE_CONFIG_FAILURE_ACTIONS=9,
        SC_ACTION_RESTART=10,
        SERVICE_STOP=11,
        SERVICE_QUERY_STATUS=13,
        SERVICE_STOPPED=14,
        SERVICE_RUNNING=15,
        SERVICE_CONTROL_STOP=16,
        SERVICE_STOP_PENDING=17,
        OpenSCManager=lambda *args: manager,
        CreateService=lambda *args: calls.append(("create", args)) or service_handle,
        OpenService=lambda *args: calls.append(("open", args)) or service_handle,
        ChangeServiceConfig=lambda *args: calls.append(("change", args)),
        ChangeServiceConfig2=lambda *args: calls.append(("change2", args)),
        StartService=lambda *args: calls.append(("start", args)),
        QueryServiceStatus=lambda _service: (0, api.SERVICE_STOPPED),
        ControlService=lambda *args: calls.append(("control", args)),
        DeleteService=lambda *args: calls.append(("delete", args)),
        CloseServiceHandle=lambda handle: calls.append(("close", handle)),
    )
    monkeypatch.setitem(sys.modules, "win32con", SimpleNamespace(DELETE=0x00010000))
    for name, handler in overrides.items():
        setattr(api, name, handler)
    monkeypatch.setitem(sys.modules, "win32service", api)
    monkeypatch.setattr(service, "_current_user_sid", lambda: "S-1-5-21-test")
    monkeypatch.setattr(service, "_set_directory_acl", lambda *_args, **_kwargs: None)
    return api, calls, manager, service_handle


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_install_sensor_service_sets_local_system_and_failure_recovery(monkeypatch, tmp_path):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))

    service.install_sensor_service()

    create = next(args for kind, args in calls if kind == "create")
    assert create[1] == service.SERVICE_NAME
    assert create[5] == api.SERVICE_AUTO_START
    assert create[7].startswith('"') and "--sensor-service" in create[7]
    assert create[11] == "LocalSystem"
    recovery = next(
        args[2] for kind, args in calls if kind == "change2" and args[1] == api.SERVICE_CONFIG_FAILURE_ACTIONS
    )
    assert recovery["Actions"] == [(api.SC_ACTION_RESTART, 5000), (api.SC_ACTION_RESTART, 15000)]
    assert any(kind == "start" for kind, _args in calls)


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_install_sensor_service_repairs_existing_service_account_and_command(monkeypatch, tmp_path):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))

    def service_already_exists(*_args):
        raise api.error(1073)

    api.CreateService = service_already_exists
    service.install_sensor_service()

    change = next(args for kind, args in calls if kind == "change")
    assert change[2] == api.SERVICE_AUTO_START
    assert "--sensor-service" in change[4]
    assert change[8] == "LocalSystem"
    assert any(kind == "start" for kind, _args in calls)


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_install_sensor_service_restarts_running_existing_service(monkeypatch, tmp_path):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    monkeypatch.setattr(service.time, "sleep", lambda _duration: None)

    def service_already_exists(*_args):
        raise api.error(1073)

    api.CreateService = service_already_exists
    states = iter((api.SERVICE_RUNNING, api.SERVICE_STOPPED))
    api.QueryServiceStatus = lambda _service: (0, next(states))
    service.install_sensor_service()

    control_index = next(index for index, call in enumerate(calls) if call[0] == "control")
    start_index = next(index for index, call in enumerate(calls) if call[0] == "start")
    assert calls[control_index][1][1] == api.SERVICE_CONTROL_STOP
    assert control_index < start_index


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_install_sensor_service_fails_closed_if_running_service_will_not_stop(monkeypatch, tmp_path):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    clock = [0.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.time, "sleep", lambda duration: clock.__setitem__(0, clock[0] + duration))

    def service_already_exists(*_args):
        raise api.error(1073)

    api.CreateService = service_already_exists
    api.QueryServiceStatus = lambda _service: (0, api.SERVICE_RUNNING)
    with pytest.raises(RuntimeError, match="did not stop before its runtime was updated"):
        service.install_sensor_service()

    assert any(kind == "control" for kind, _args in calls)
    assert not any(kind == "start" for kind, _args in calls)


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_uninstall_sensor_service_stops_before_deleting(monkeypatch):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    states = iter((api.SERVICE_RUNNING, api.SERVICE_STOPPED))
    api.QueryServiceStatus = lambda _service: (0, next(states))

    service.uninstall_sensor_service()

    control_index = next(index for index, call in enumerate(calls) if call[0] == "control")
    delete_index = next(index for index, call in enumerate(calls) if call[0] == "delete")
    assert calls[control_index][1][1] == api.SERVICE_CONTROL_STOP
    assert control_index < delete_index
    open_call = next(args for kind, args in calls if kind == "open")
    assert open_call[2] == api.SERVICE_STOP | 0x00010000 | api.SERVICE_QUERY_STATUS
    assert not hasattr(api, "DELETE")


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_uninstall_sensor_service_keeps_service_if_stop_times_out(monkeypatch):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)
    clock = [0.0]
    monkeypatch.setattr(service.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(service.time, "sleep", lambda duration: clock.__setitem__(0, clock[0] + duration))
    api.QueryServiceStatus = lambda _service: (0, api.SERVICE_RUNNING)

    with pytest.raises(RuntimeError, match="did not stop before uninstall"):
        service.uninstall_sensor_service()

    assert any(kind == "control" for kind, _args in calls)
    assert not any(kind == "delete" for kind, _args in calls)


@pytest.mark.skipif(os.name != "nt", reason="SCM lifecycle is Windows-specific")
def test_uninstall_sensor_service_is_idempotent_when_not_installed(monkeypatch):
    api, calls, _manager, _service_handle = _fake_scm(monkeypatch)

    def service_missing(*_args):
        raise api.error(1060)

    api.OpenService = service_missing
    service.uninstall_sensor_service()

    assert not any(kind in {"control", "delete"} for kind, _args in calls)
    assert any(kind == "close" for kind, _args in calls)


@pytest.mark.skipif(__import__("os").name != "nt", reason="DPAPI machine-scope protection is Windows-only")
def test_machine_dpapi_secret_roundtrip():
    encrypted = service.protect_sensor_secret(SECRET)
    assert encrypted != SECRET
    assert service.unprotect_sensor_secret(encrypted) == SECRET

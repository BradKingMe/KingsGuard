import base64
import io
import json
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel import remote_sensor_service as service

SECRET = "paired-remote-sensor-key-for-tests-012345"
TOKEN = "t" * 43
PROTECTED = base64.b64encode(b"machine protected data" * 3).decode("ascii")


def test_lifecycle_heartbeat_timeout_reports_only_safe_collector_status(tmp_path):
    repository_root = Path(__file__).resolve().parents[2]
    qualifier = runpy.run_path(str(repository_root / "scripts" / "qualify_remote_sensor_service.py"))
    status_path = tmp_path / "status.json"
    status_path.write_text(
        json.dumps(
            {
                "collector_status": "restarting",
                "error": "collector_exited",
                "collector_health": {
                    "status": "running",
                    "phase": "heartbeat_pending",
                    "last_send_error": "sslerror",
                    "process_alive": True,
                    "private_detail": "must never appear in diagnostics",
                },
                "sensor_secret": "must never appear in diagnostics",
            }
        ),
        encoding="utf-8",
    )

    class Gateway:
        @staticmethod
        def wait_for_heartbeats(_count):
            raise RuntimeError("heartbeat timeout")

    with pytest.raises(RuntimeError) as error:
        qualifier["_wait_heartbeat"](Gateway(), 1, status_path)

    assert "collector_status" in str(error.value)
    assert "collector_exited" in str(error.value)
    assert "sslerror" in str(error.value)
    assert "heartbeat_pending" in str(error.value)
    assert '"process_alive":true' in str(error.value)
    assert "must never appear" not in str(error.value)
    assert "private_detail" not in str(error.value)


def test_lifecycle_command_failure_keeps_only_allowlisted_uninstall_diagnostic(monkeypatch):
    repository_root = Path(__file__).resolve().parents[2]
    qualifier = runpy.run_path(str(repository_root / "scripts" / "qualify_remote_sensor_service.py"))
    result = SimpleNamespace(
        returncode=1,
        stdout="KG_SENSOR_UNINSTALL_SERVICE_REMOVED",
        stderr="private runner path should not be copied to diagnostics",
    )
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs: result)

    with pytest.raises(RuntimeError, match="last stage KG_SENSOR_UNINSTALL_SERVICE_REMOVED") as exc:
        qualifier["_run_checked"](["test"], label="Uninstall diagnostic test")

    assert "private runner path" not in str(exc.value)


def test_lifecycle_command_failure_includes_safe_payload_cleanup_category(monkeypatch):
    repository_root = Path(__file__).resolve().parents[2]
    qualifier = runpy.run_path(str(repository_root / "scripts" / "qualify_remote_sensor_service.py"))
    result = SimpleNamespace(
        returncode=1,
        stdout="",
        stderr="sensor_uninstall_payload_remove_install_tree_UnauthorizedAccessException",
    )
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs: result)

    with pytest.raises(RuntimeError, match="sensor_uninstall_payload_remove_install_tree_UnauthorizedAccessException") as exc:
        qualifier["_run_checked"](["test"], label="Uninstall diagnostic test")

    assert "runner" not in str(exc.value)


def test_win32_error_code_reads_numeric_code_without_message():
    error = SimpleNamespace(args=(1072, "OpenService", "private operating system message"))

    assert service._win32_error_code(error) == 1072
    assert "private operating system message" not in str(service._win32_error_code(error))


def config(**changes):
    values = {
        "version": 1,
        "generation": 1,
        "api_url": "https://kingsguard.example.test:8443",
        "sensor_id": "sensor_remote_01",
        "asset_id": "endpoint_remote_01",
        "protected_secret": PROTECTED,
        "channels": ["Security", "System"],
        "include_firewall_log": False,
        "ca_bundle": None,
    }
    values.update(changes)
    return values


def test_config_requires_https_origin_one_asset_and_fixed_event_sources(tmp_path):
    parsed = service.RemoteSensorConfig.model_validate(config())
    assert parsed.channels == ["Security", "System"]
    assert parsed.api_url == "https://kingsguard.example.test:8443"

    ca_file = tmp_path / "org-ca.pem"
    ca_file.write_text("certificate", encoding="utf-8")
    assert service.RemoteSensorConfig.model_validate(config(ca_bundle=str(ca_file))).ca_bundle == str(ca_file)

    rejected = [
        config(api_url="http://kingsguard.example.test:8443"),
        config(api_url="http://127.0.0.1:8000"),
        config(api_url="https://user:password@kingsguard.example.test"),
        config(api_url="https://kingsguard.example.test/api"),
        config(api_url="https://kingsguard.example.test?redirect=1"),
        config(sensor_id="../other"),
        config(asset_id="asset;command"),
        config(channels=["Security", "Security"]),
        config(channels=["Security", "C:\\Windows\\System32\\cmd.exe"]),
        config(channels=[], include_firewall_log=False),
        config(command="powershell.exe"),
        config(protected_secret="not base64 or ciphertext"),
        config(ca_bundle="relative-ca.pem"),
    ]
    for value in rejected:
        with pytest.raises(ValueError):
            service.RemoteSensorConfig.model_validate(value)


def test_config_file_is_atomic_bounded_and_reparse_points_are_rejected(tmp_path):
    path = tmp_path / "control" / "sensor.json"
    saved = service.write_config(path, config())
    assert saved.sensor_id == "sensor_remote_01"
    assert service.read_config(path).asset_id == "endpoint_remote_01"
    assert SECRET not in path.read_text(encoding="utf-8")
    assert not path.with_name("sensor.json.tmp").exists()

    malformed = tmp_path / "malformed.json"
    malformed.write_text('{"command":"cmd.exe"}', encoding="utf-8")
    link = tmp_path / "link.json"
    try:
        link.symlink_to(malformed)
    except (OSError, NotImplementedError):
        return
    with pytest.raises(ValueError, match="regular file"):
        service.read_config(link)
    with pytest.raises(ValueError, match="regular file"):
        service.write_config(link, config())


def test_pairing_requires_exactly_one_asset_and_stores_only_machine_protected_value(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return {"sensor_id": "sensor_remote_01", "asset_ids": ["endpoint_remote_01"], "secret": SECRET}

    calls = []

    class Client:
        def __init__(self, **kwargs):
            calls.append(("client", kwargs))

        def post(self, url, json):
            calls.append(("post", url, json))
            return Response()

        def close(self):
            calls.append(("close",))

    monkeypatch.setattr(service.httpx, "Client", Client)
    monkeypatch.setattr(service, "tls_context", lambda ca_bundle: "verified tls context")
    monkeypatch.setattr(service, "protect_sensor_secret", lambda secret: base64.b64encode(b"dpapi:" + secret.encode()).decode())

    paired = service.pair_remote_sensor(
        "https://kingsguard.example.test:8443",
        TOKEN,
        "sensor_remote_01",
        "endpoint_remote_01",
        ["Security"],
    )
    assert paired.asset_id == "endpoint_remote_01"
    assert paired.protected_secret != SECRET
    assert json.loads(paired.model_dump_json())["protected_secret"] != SECRET
    assert [call[0] for call in calls] == ["client", "post", "close"]
    assert calls[0][1]["follow_redirects"] is False
    assert calls[0][1]["trust_env"] is False
    assert calls[1][2]["token"] == TOKEN


def test_pairing_refuses_multi_asset_response_and_does_not_retry_consumed_token(monkeypatch):
    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {
                "sensor_id": "sensor_remote_01",
                "asset_ids": ["endpoint_remote_01", "endpoint_other"],
                "secret": SECRET,
            }

    calls = []

    class Client:
        def __init__(self, **_kwargs):
            pass

        def post(self, *_args, **_kwargs):
            calls.append("post")
            return Response()

        def close(self):
            calls.append("close")

    monkeypatch.setattr(service.httpx, "Client", Client)
    monkeypatch.setattr(service, "tls_context", lambda _ca: None)
    with pytest.raises(RuntimeError, match="not restricted"):
        service.pair_remote_sensor(
            "https://kingsguard.example.test",
            TOKEN,
            "sensor_remote_01",
            "endpoint_remote_01",
            ["Security"],
        )
    assert calls == ["post", "close"]


def test_pairing_rejects_insecure_url_before_network_call(monkeypatch):
    called = []
    monkeypatch.setattr(service.httpx, "Client", lambda **_kwargs: called.append(True))
    with pytest.raises(ValueError, match="HTTPS origin"):
        service.pair_remote_sensor(
            "http://127.0.0.1:8000",
            TOKEN,
            "sensor_remote_01",
            "endpoint_remote_01",
            ["Security"],
        )
    assert called == []


def test_install_mode_reads_and_removes_pairing_token_from_environment(monkeypatch, tmp_path, capsys):
    root = tmp_path / "KingsGuardRemoteSensor"
    config_path = root / "control" / "sensor.json"
    status_path = root / "status" / "status.json"
    state_path = root / "state"
    monkeypatch.setattr(service, "ensure_storage", lambda: (root, config_path, status_path, state_path))
    monkeypatch.setattr(
        service,
        "pair_remote_sensor",
        lambda *_args: service.RemoteSensorConfig.model_validate(config()),
    )
    installed = []
    monkeypatch.setattr(service, "install_service", lambda *_args: installed.append(True))
    monkeypatch.setenv("SENTINEL_SENSOR_ENROLLMENT_TOKEN", TOKEN)
    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", "obsolete-development-secret")

    service.main(
        [
            "--install",
            "--api-url",
            "https://kingsguard.example.test",
            "--sensor-id",
            "sensor_remote_01",
            "--asset-id",
            "endpoint_remote_01",
            "--channel",
            "Security",
        ]
    )

    assert "SENTINEL_SENSOR_ENROLLMENT_TOKEN" not in os.environ
    assert "SENTINEL_SENSOR_SECRET" not in os.environ
    assert installed == [True]
    assert service.read_config(config_path).asset_id == "endpoint_remote_01"
    assert TOKEN not in capsys.readouterr().out


def test_install_mode_never_silently_replaces_existing_pairing(monkeypatch, tmp_path):
    root = tmp_path / "KingsGuardRemoteSensor"
    config_path = root / "control" / "sensor.json"
    status_path = root / "status" / "status.json"
    state_path = root / "state"
    service.write_config(config_path, config())
    monkeypatch.setattr(service, "ensure_storage", lambda: (root, config_path, status_path, state_path))
    monkeypatch.setenv("SENTINEL_SENSOR_ENROLLMENT_TOKEN", TOKEN)
    with pytest.raises(SystemExit):
        service.main(
            [
                "--install",
                "--api-url",
                "https://kingsguard.example.test",
                "--sensor-id",
                "sensor_remote_01",
                "--asset-id",
                "endpoint_remote_01",
                "--channel",
                "Security",
            ]
        )
    assert "SENTINEL_SENSOR_ENROLLMENT_TOKEN" not in os.environ


def test_collector_command_is_fixed_scoped_and_never_contains_secrets(tmp_path):
    parsed = service.RemoteSensorConfig.model_validate(config(include_firewall_log=True))
    args = service.collector_command(parsed, tmp_path, "KingsGuardSensor.exe")
    assert args[:2] == ["KingsGuardSensor.exe", "--windows-sensor"]
    assert args[args.index("--sensor-id") + 1] == "sensor_remote_01"
    assert args[args.index("--asset-id") + 1] == "endpoint_remote_01"
    assert args.count("--channel") == 2
    assert "--include-firewall-log" in args
    assert "--stop-on-stdin-close" in args
    assert SECRET not in args and PROTECTED not in args
    assert not any("powershell" in value.lower() or "--command" in value for value in args)


def test_child_environment_contains_only_transient_key_and_drops_pairing_token(monkeypatch):
    monkeypatch.setenv("SENTINEL_SENSOR_ENROLLMENT_TOKEN", TOKEN)
    monkeypatch.setenv("SENTINEL_OTHER_SECRET", "must not be inherited")
    environment = service._collector_environment(SECRET)
    assert environment["SENTINEL_SENSOR_SECRET"] == SECRET
    assert environment["SENTINEL_SENSOR_SERVICE_STATUS"] == "1"
    assert "SENTINEL_SENSOR_ENROLLMENT_TOKEN" not in environment
    assert "SENTINEL_OTHER_SECRET" not in environment


def test_start_collector_uses_no_shell_and_never_places_key_in_arguments(monkeypatch, tmp_path):
    captured = {}
    marker = SimpleNamespace()

    def popen(args, **kwargs):
        captured.update(args=args, **kwargs)
        return marker

    monkeypatch.setattr(service.subprocess, "Popen", popen)
    parsed = service.RemoteSensorConfig.model_validate(config())
    process = service.start_collector(parsed, tmp_path, SECRET, "KingsGuardSensor.exe")
    assert process is marker
    assert captured["shell"] is False
    assert captured["stdin"] == service.subprocess.PIPE
    assert captured["stdout"] == service.subprocess.PIPE
    assert captured["stderr"] == service.subprocess.PIPE
    assert captured["text"] is True
    assert captured["env"]["SENTINEL_SENSOR_SERVICE_STATUS"] == "1"
    assert Path(captured["env"]["SENTINEL_RUNTIME_DATA_DIR"]) == tmp_path
    assert SECRET not in captured["args"]
    assert captured["env"]["SENTINEL_SENSOR_SECRET"] == SECRET


def test_collector_output_keeps_only_allowlisted_health_codes():
    process = SimpleNamespace(
        stdout=io.StringIO(
            "x" * 5000
            + "\n"
            + json.dumps(
                {
                    "status": "running",
                    "phase": "heartbeat_pending",
                    "last_send_error": "sslerror",
                    "outbox_error": None,
                    "event_message": "private telemetry must be discarded",
                }
            )
            + "\n"
            + json.dumps({"status": "unexpected", "last_send_error": "private telemetry"})
            + "\n"
        )
    )
    health = {}
    lock = service.threading.Lock()
    service._watch_collector_output(process, health, lock)
    assert health == {
        "status": "running",
        "phase": "heartbeat_pending",
        "last_send_error": "sslerror",
        "outbox_error": None,
    }
    assert "private telemetry" not in json.dumps(health)


def test_collector_stderr_is_reduced_to_a_safe_category():
    process = SimpleNamespace(
        stderr=io.StringIO(
            '  File "C:\\private\\path\\windows_sensor.py", line 812, in main\n'
            "RuntimeError: private-path and private detail\n"
        )
    )
    health = {}
    lock = service.threading.Lock()
    service._watch_collector_stderr(process, health, lock)
    assert health == {
        "stderr_category": "python_exception",
        "stderr_exception_type": "RuntimeError",
        "stderr_source_file": "windows_sensor.py",
        "stderr_source_line": 812,
    }
    assert "private-path" not in json.dumps(health)
    assert "private detail" not in json.dumps(health)


def test_service_worker_stops_child_and_status_contains_no_secret(monkeypatch, tmp_path):
    root = tmp_path / "KingsGuardRemoteSensor"
    config_path = root / "control" / "sensor.json"
    status_path = root / "status" / "service-status.json"
    state_path = root / "state"
    service.write_config(config_path, config())
    monkeypatch.setattr(service, "service_paths", lambda: (root, config_path, status_path, state_path))
    monkeypatch.setattr(service, "ensure_storage", lambda: (root, config_path, status_path, state_path))
    monkeypatch.setattr(service, "unprotect_sensor_secret", lambda _value: SECRET)
    started = []
    stopped = []

    class Child:
        exit_code = None

        def poll(self):
            return self.exit_code

    def stop_child(child, **_kwargs):
        child.exit_code = 0
        stopped.append(child)

    class StopAfterWait:
        stopping = False

        def is_set(self):
            return self.stopping

        def wait(self, _timeout):
            self.stopping = True

    monkeypatch.setattr(service, "start_collector", lambda *args: started.append(args) or Child())
    monkeypatch.setattr(service, "stop_collector", stop_child)
    service.run_service_worker(config_path, status_path, StopAfterWait(), poll_seconds=0.01, executable="agent.exe")

    status = json.loads(status_path.read_text(encoding="utf-8"))
    assert status["collector_status"] == "stopped"
    assert status["sensor_id"] == "sensor_remote_01"
    assert status["collector_health"]["process_alive"] is False
    assert status["collector_health"]["process_exit_code"] == 0
    assert SECRET not in status_path.read_text(encoding="utf-8")
    assert len(started) == 1 and started[0][2] == SECRET
    assert len(stopped) == 1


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
    for name, handler in overrides.items():
        setattr(api, name, handler)
    monkeypatch.setitem(sys.modules, "win32service", api)
    monkeypatch.setitem(sys.modules, "win32con", SimpleNamespace(DELETE=0x00010000))
    return api, calls, manager, service_handle


@pytest.mark.skipif(os.name != "nt", reason="Windows Service Control Manager is Windows-specific")
def test_install_remote_service_uses_local_system_and_recovery_actions(monkeypatch, tmp_path):
    api, calls, _manager, _handle = _fake_scm(monkeypatch)
    config_path = tmp_path / "control" / "sensor.json"
    status_path = tmp_path / "status" / "service.json"
    monkeypatch.setattr(service, "ensure_storage", lambda: (tmp_path, config_path, status_path, tmp_path / "state"))
    monkeypatch.setattr(service, "read_config", lambda _path: service.RemoteSensorConfig.model_validate(config()))

    service.install_service(config_path, status_path)

    create = next(args for kind, args in calls if kind == "create")
    assert create[1] == service.SERVICE_NAME
    assert create[5] == api.SERVICE_AUTO_START
    assert create[7].startswith('"') and "--remote-sensor-service" in create[7]
    assert create[11] == "LocalSystem"
    assert SECRET not in create[7]
    recovery = next(args[2] for kind, args in calls if kind == "change2" and args[1] == api.SERVICE_CONFIG_FAILURE_ACTIONS)
    assert recovery["Actions"] == [(api.SC_ACTION_RESTART, 5000), (api.SC_ACTION_RESTART, 15000)]
    assert any(kind == "start" for kind, _args in calls)


@pytest.mark.skipif(os.name != "nt", reason="Windows Service Control Manager is Windows-specific")
def test_uninstall_remote_service_stops_before_delete(monkeypatch):
    api, calls, _manager, _handle = _fake_scm(monkeypatch)
    states = iter((api.SERVICE_RUNNING, api.SERVICE_STOPPED))
    api.QueryServiceStatus = lambda _service: (0, next(states))

    service.uninstall_service()

    assert next(i for i, call in enumerate(calls) if call[0] == "control") < next(
        i for i, call in enumerate(calls) if call[0] == "delete"
    )
    open_call = next(args for kind, args in calls if kind == "open")
    assert open_call[2] == api.SERVICE_STOP | 0x00010000 | api.SERVICE_QUERY_STATUS


@pytest.mark.skipif(os.name != "nt", reason="Windows Service Control Manager is Windows-specific")
def test_uninstall_remote_service_reports_safe_delete_error_code(monkeypatch):
    api, _calls, _manager, _handle = _fake_scm(monkeypatch)

    def fail_delete(*_args):
        raise api.error(1072)

    api.DeleteService = fail_delete
    with pytest.raises(RuntimeError, match="sensor_uninstall_delete_service_winerror_1072") as exc:
        service.uninstall_service()

    assert "1072" in str(exc.value)
    assert "specified service" not in str(exc.value)


def test_purge_is_fixed_to_programdata_and_rejects_reparse_points(monkeypatch, tmp_path):
    root = tmp_path / "KingsGuardRemoteSensor"
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path))
    (root / "state").mkdir(parents=True)
    (root / "state" / "queue.bin").write_bytes(b"encrypted")
    service.purge_local_data()
    assert not root.exists()

    (root / "state").mkdir(parents=True)
    external = tmp_path / "external"
    external.mkdir()
    (external / "do-not-delete").write_text("kept", encoding="utf-8")
    junction = root / "state" / "link"
    try:
        junction.symlink_to(external, target_is_directory=True)
    except (OSError, NotImplementedError):
        return
    with pytest.raises(RuntimeError, match="reparse point"):
        service.purge_local_data()
    assert (external / "do-not-delete").exists()

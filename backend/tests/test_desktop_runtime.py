from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from types import SimpleNamespace

from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, inspect, select, text
from sqlalchemy.orm import sessionmaker

from sentinel import api, security, worker
from sentinel.db import make_engine
from sentinel.desktop_runtime import initialize_database
from sentinel.models import Asset, Audit, Control, Sensor, User
from sentinel.security import cipher


def test_first_run_admin_is_local_and_one_time(harness, monkeypatch):
    _, factory, cfg = harness
    with factory() as db:
        db.execute(delete(User))
        db.commit()
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "desktop_control_token": "x" * 48,
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(security, "settings", lambda: desktop_cfg)
    local_client = TestClient(
        api.app,
        base_url=desktop_cfg.desktop_origin,
        client=("127.0.0.1", 4444),
    )
    assert local_client.get("/api/setup/status").json() == {"setup_required": True}
    headers = {"Origin": desktop_cfg.desktop_origin, "X-Sentinel-Request": "1"}
    response = local_client.post(
        "/api/setup/admin",
        headers=headers,
        json={
            "organization_name": "Northstar Security",
            "username": "first-admin",
            "password": "a-secure-first-run-password",
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["role"] == "admin"
    assert response.headers.get("set-cookie")
    assert local_client.get("/api/setup/status").json() == {"setup_required": False}
    repeated = local_client.post(
        "/api/setup/admin",
        headers=headers,
        json={"organization_name": "Second Org", "username": "second-admin", "password": "another-secure-password"},
    )
    assert repeated.status_code == 409
    with factory() as db:
        assert db.scalar(select(User).where(User.username == "first-admin"))
        assert db.scalar(select(User).where(User.username == "second-admin")) is None
        assert db.scalar(select(Audit).where(Audit.operation == "user.created"))


def test_first_run_admin_refuses_non_loopback_clients(harness, monkeypatch):
    _, _, cfg = harness
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "desktop_control_token": "x" * 48,
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    remote_client = TestClient(
        api.app,
        base_url=desktop_cfg.desktop_origin,
        client=("198.51.100.9", 4444),
    )
    assert remote_client.get("/api/setup/status").status_code == 403


def test_desktop_static_console_serves_index_and_assets(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<main>KingsGuard desktop console</main>", encoding="utf-8")
    (tmp_path / "assets" / "app.js").write_text("globalThis.kingsGuardReady = true", encoding="utf-8")
    app = FastAPI()
    api.mount_desktop_console(app, tmp_path)
    client = TestClient(app)
    assert "KingsGuard desktop console" in client.get("/").text
    assert "kingsGuardReady" in client.get("/assets/app.js").text


def test_desktop_database_migrations_and_controls_use_selected_database(tmp_path):
    backend_root = Path(__file__).resolve().parents[1]
    database_url = f"sqlite:///{(tmp_path / 'desktop.db').as_posix()}"
    initialize_database(backend_root, database_url)
    engine = make_engine(database_url)
    sensor_columns = {column["name"] for column in inspect(engine).get_columns("sensors")}
    assert {
        "outbox_events",
        "outbox_bytes",
        "outbox_capacity_bytes",
        "outbox_batches",
        "outbox_error",
        "outbox_reported_at",
        "source_kind",
        "source_status",
        "source_records",
        "source_events",
        "source_unsupported",
        "source_rejected",
        "source_rotation_gap",
        "source_error",
        "source_reported_at",
    } <= sensor_columns
    assert "organization_id" in {column["name"] for column in inspect(engine).get_columns("users")}
    assert "organizations" in inspect(engine).get_table_names()
    assert "sensor_pairing_tokens" in inspect(engine).get_table_names()
    factory = sessionmaker(engine)
    with factory() as db:
        assert db.get(Control, "write")
        assert db.get(Control, "worker")
        assert db.scalar(select(User.id)) is None
    engine.dispose()


def test_sensor_pairing_migration_downgrade_removes_pairing_table(tmp_path):
    backend_root = Path(__file__).resolve().parents[1]
    database_url = f"sqlite:///{(tmp_path / 'pairing-downgrade.db').as_posix()}"
    config = Config(str(backend_root / "alembic.ini"))
    config.set_main_option("script_location", str(backend_root / "migrations"))
    config.attributes["database_url"] = database_url
    command.upgrade(config, "head")

    engine = make_engine(database_url)
    assert "sensor_pairing_tokens" in inspect(engine).get_table_names()
    engine.dispose()

    command.downgrade(config, "20261126_organization_profile")
    engine = make_engine(database_url)
    assert "sensor_pairing_tokens" not in inspect(engine).get_table_names()
    engine.dispose()


def test_organization_migration_preserves_existing_users_and_assets(tmp_path):
    backend_root = Path(__file__).resolve().parents[1]
    database_url = f"sqlite:///{(tmp_path / 'organization-upgrade.db').as_posix()}"
    config = Config(str(backend_root / "alembic.ini"))
    config.set_main_option("script_location", str(backend_root / "migrations"))
    config.attributes["database_url"] = database_url
    command.upgrade(config, "20261126_sensor_outbox_health")

    engine = make_engine(database_url)
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO assets (id, kind, criticality, authorized, protected, last_seen) "
                "VALUES ('legacy-host', 'endpoint', 'high', 1, 0, NULL)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO users (id, username, password_hash, role, disabled) "
                "VALUES ('legacy-user-id', 'legacy-admin', 'old-hash', 'admin', 0)"
            )
        )
    engine.dispose()

    command.upgrade(config, "head")
    engine = make_engine(database_url)
    with engine.connect() as connection:
        user = connection.execute(text("SELECT username, organization_id FROM users WHERE id='legacy-user-id'")).one()
        asset = connection.execute(text("SELECT id, authorized FROM assets WHERE id='legacy-host'")).one()
        organization = connection.execute(text("SELECT id, name FROM organizations")).one()
    assert user == ("legacy-admin", "default")
    assert asset == ("legacy-host", 1)
    assert organization == ("default", "My organization")
    engine.dispose()


def test_event_worker_exits_when_desktop_runtime_requests_shutdown(monkeypatch):
    stop_event = Event()
    batches = []

    class DummySession:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

    monkeypatch.setattr(worker, "SessionLocal", DummySession)
    monkeypatch.setattr(worker, "settings", lambda: SimpleNamespace(redis_url=""))

    def process(_db):
        batches.append(True)
        if len(batches) == 2:
            stop_event.set()
        return 0

    monkeypatch.setattr(worker, "process_batch", process)
    worker.run(stop_event, idle_seconds=0.001)
    assert len(batches) == 2


def test_desktop_runtime_restarts_only_the_saved_authorized_event_collector(harness, monkeypatch):
    _, factory, cfg = harness
    secret = "one-time-sensor-signing-secret-with-enough-length"
    observed = []
    with factory() as db:
        db.add(Asset(id="desktop-host", kind="endpoint", authorized=True))
        db.add(
            Sensor(
                id="desktop-events",
                secret_encrypted=cipher().encrypt(secret.encode()).decode(),
                asset_ids=["desktop-host"],
            )
        )
        db.add(
            Control(
                id="desktop_monitor",
                value={
                    "sensor_id": "desktop-events",
                    "asset_id": "desktop-host",
                    "channels": ["Security", "System"],
                    "include_firewall_log": False,
                    "auto_start_on_login": True,
                },
            )
        )
        db.commit()
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "desktop_control_token": "x" * 48,
        }
    )
    monkeypatch.setattr(api, "SessionLocal", factory)
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(
        api,
        "write_desktop_sensor_service_config",
        lambda *args, **kwargs: observed.append((args, kwargs)),
    )
    api.start_desktop_monitoring()
    assert observed[0][0][0].id == "desktop-events"
    assert observed[0][0][1].id == "desktop-host"
    assert observed[0][1] == {
        "mode": "events",
        "generation": 1,
        "channels": ["Security", "System"],
        "include_firewall_log": False,
    }
    with factory() as db:
        assert db.scalar(select(Audit).where(Audit.operation == "sensor.service_autostart_configured"))


def test_desktop_sensor_service_config_is_scoped_and_cleared_on_stop(harness, monkeypatch, tmp_path):
    client, factory, cfg = harness
    from conftest import signin

    secret = "sensor-service-signing-secret-long-enough-for-test"
    with factory() as db:
        db.add_all(
            [
                Asset(id="service-host", kind="endpoint", authorized=True),
                Asset(id="unauthorized-host", kind="endpoint", authorized=False),
                Sensor(
                    id="service-network",
                    secret_encrypted=cipher().encrypt(secret.encode()).decode(),
                    asset_ids=["service-host"],
                ),
                Sensor(
                    id="unapproved-network",
                    secret_encrypted=cipher().encrypt(secret.encode()).decode(),
                    asset_ids=["unauthorized-host"],
                ),
            ]
        )
        db.commit()

    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "desktop_control_token": "x" * 48,
            "desktop_sensor_service_config": str(tmp_path / "control" / "sensor-service.json"),
            "desktop_sensor_service_status": str(tmp_path / "status" / "sensor-service-status.json"),
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(api, "service_state", lambda: {"installed": True, "state": "running"})
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    configured = []
    cleared = []
    run_state = {"installed": True, "state": "running", "run": None}
    monkeypatch.setattr(
        api, "write_desktop_sensor_service_config", lambda *args, **kwargs: configured.append((args, kwargs))
    )
    monkeypatch.setattr(api, "clear_desktop_sensor_service_config", lambda: cleared.append(True))
    monkeypatch.setattr(api, "desktop_sensor_service_status", lambda: run_state)
    signin(client)
    headers = {"X-Sentinel-Request": "1"}

    body = {
        "sensor_id": "service-network",
        "interface_id": "all",
        "confirmed_authorized_network": True,
        "auto_start_on_login": True,
    }
    started = client.post("/api/network/local/start", headers=headers, json=body)
    assert started.status_code == 202, started.text
    assert configured and configured[0][0][0].id == "service-network"
    assert configured[0][1]["mode"] == "network"
    with factory() as db:
        saved = db.get(Control, "desktop_monitor").value
        assert saved["sensor_id"] == "service-network"
        assert saved["auto_start_on_login"] is True

    run_state["run"] = {
        "mode": "network",
        "sensor_id": "service-network",
        "asset_id": "service-host",
        "collector_status": "running",
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "packets_seen": 41,
            "events_forwarded": 7,
            "reader_queue_capacity": 10000,
            "callback_samples": 3,
            "driver_missed": 0,
        },
    }
    live = client.get("/api/network/local")
    assert live.status_code == 200
    run = live.json()["runs"]["service-network"]
    assert run["packets_seen"] == 41
    assert run["events_forwarded"] == 7
    assert run["reader_queue_capacity"] == 10000
    run_state["run"] = {
        "mode": "events",
        "sensor_id": "service-events",
        "asset_id": "service-host",
        "collector_status": "running",
        "metrics": {
            "outbox_events": 12,
            "outbox_bytes": 4096,
            "outbox_capacity_bytes": 67108864,
            "outbox_batches": 2,
            "last_send_error": "http_503",
            "outbox_error": "spool_full",
        },
    }
    local = client.get("/api/sensors/local")
    assert local.status_code == 200
    local_run = local.json()["runs"]["service-events"]
    assert local_run["outbox_events"] == 12
    assert local_run["outbox_capacity_bytes"] == 67108864
    assert local_run["last_send_error"] == "http_503"
    assert local_run["outbox_error"] == "spool_full"
    run_state["run"] = None
    denied = client.post(
        "/api/network/local/start",
        headers=headers,
        json={**body, "sensor_id": "unapproved-network"},
    )
    assert denied.status_code == 422
    assert len(configured) == 1

    run_state["run"] = {
        "mode": "network",
        "sensor_id": "service-network",
        "asset_id": "service-host",
        "collector_status": "running",
    }
    stopped = client.post("/api/network/local/service-network/stop", headers=headers)
    assert stopped.status_code == 200, stopped.text
    assert cleared == [True]
    with factory() as db:
        assert db.get(Control, "desktop_monitor").value == {}


def test_desktop_distribution_disables_packet_capture_until_sensor_service_exists(harness, monkeypatch):
    _, _, cfg = harness
    client = TestClient(api.app, client=("127.0.0.1", 4444))
    from conftest import signin

    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "desktop_control_token": "x" * 48,
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(api, "service_state", lambda: {"installed": False, "state": "missing"})
    signin(client)
    response = client.get("/api/network/local")
    assert response.status_code == 200
    assert response.json()["available"] is False
    assert "Windows sensor service is not installed" in response.json()["reason"]

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from sentinel.api import app
from sentinel.db import get_db
from sentinel.models import Base, Control, Organization, User
from sentinel.security import passwords

PASSWORD = "local-integration-password-long-enough"


@pytest.fixture
def harness(tmp_path, monkeypatch):
    from sentinel import config

    cfg = config.settings().model_copy(
        update={
            "environment": "test",
            "database_url": f"sqlite:///{tmp_path / 'test.db'}",
            "audit_key": "test-audit-key-" + "a" * 48,
            "secret_key": "test-secret-key-" + "b" * 48,
            "admin_username": "admin",
            "admin_password": PASSWORD,
            "local_auth": True,
            "secure_cookies": False,
            "allowed_origins": ["http://testserver"],
            "llm_provider": "offline",
            "simulation_enabled": True,
        }
    )
    monkeypatch.setattr(config, "settings", lambda: cfg)
    from sentinel import api, investigation, security

    for module in (security, investigation, api):
        monkeypatch.setattr(module, "settings", lambda: cfg)
    engine = create_engine(cfg.database_url, connect_args={"check_same_thread": False})

    @__import__("sqlalchemy").event.listens_for(engine, "connect")
    def sqlite_setup(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    with factory() as db:
        db.add(Organization(id="default", name="Test organization"))
        db.add_all([Control(id="write", value={}), Control(id="worker", value={})])
        db.add_all(
            [
                User(username=name, password_hash=passwords.hash(PASSWORD), role=role)
                for name, role in [
                    ("admin", "admin"),
                    ("analyst", "analyst"),
                    ("responder", "responder"),
                    ("responder2", "responder"),
                    ("viewer", "viewer"),
                ]
            ]
        )
        db.commit()

    def override_db():
        with factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    yield TestClient(app), factory, cfg
    app.dependency_overrides.clear()
    engine.dispose()


def signin(client, name="admin", password=PASSWORD):
    response = client.post(
        "/api/auth/login", headers={"X-Sentinel-Request": "1"}, json={"username": name, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()

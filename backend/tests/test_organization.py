from conftest import signin
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from sentinel import api, security
from sentinel.models import Audit, Organization, User


def test_setup_creates_named_organization_and_binds_first_admin(harness, monkeypatch):
    _, factory, cfg = harness
    with factory() as db:
        db.execute(delete(User))
        db.commit()
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43123",
            "allowed_origins": ["http://127.0.0.1:43123"],
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(security, "settings", lambda: desktop_cfg)
    client = TestClient(api.app, base_url=desktop_cfg.desktop_origin, client=("127.0.0.1", 43123))
    response = client.post(
        "/api/setup/admin",
        headers={"Origin": desktop_cfg.desktop_origin, "X-Sentinel-Request": "1"},
        json={
            "organization_name": "Northstar Security",
            "username": "northstar-admin",
            "password": "a-secure-first-run-password",
        },
    )
    assert response.status_code == 201, response.text
    assert client.get("/api/organization").json()["name"] == "Northstar Security"
    with factory() as db:
        user = db.scalar(select(User).where(User.username == "northstar-admin"))
        assert user.organization_id == "default"
        assert db.scalar(select(Audit).where(Audit.operation == "organization.configured"))


def test_organization_profile_is_authenticated_and_admin_rename_is_audited(harness):
    client, factory, _ = harness
    assert client.get("/api/organization").status_code == 401
    signin(client)
    profile = client.get("/api/organization")
    assert profile.status_code == 200
    assert profile.json()["id"] == "default"
    assert profile.json()["name"] == "Test organization"

    updated = client.patch(
        "/api/organization",
        headers={"X-Sentinel-Request": "1"},
        json={"name": "Northstar Security"},
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Northstar Security"
    with factory() as db:
        audit = db.scalar(select(Audit).where(Audit.operation == "organization.renamed"))
        assert audit.detail["name"] == "Northstar Security"

    signin(client, "analyst")
    denied = client.patch(
        "/api/organization",
        headers={"X-Sentinel-Request": "1"},
        json={"name": "Analyst attempt"},
    )
    assert denied.status_code == 403
    assert (
        client.post("/api/organizations", headers={"X-Sentinel-Request": "1"}, json={"name": "Another"}).status_code
        == 404
    )


def test_database_rejects_a_second_organization(harness):
    _, factory, _ = harness
    with factory() as db:
        db.add(Organization(id="another", name="Another organization"))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        else:
            raise AssertionError("The single-organization server constraint was not enforced")

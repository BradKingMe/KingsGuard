import hashlib
import hmac
import json
import time
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from conftest import signin
from fastapi import HTTPException
from sqlalchemy import select

from sentinel.detection import automation_score
from sentinel.investigation import deterministic_report, evidence_for, investigate
from sentinel.models import Action, Alert, Asset, Audit, Control, Event, Exemption, Incident, Sensor, now
from sentinel.response import approve, policy
from sentinel.security import Principal, audit, verify_audit
from sentinel.simulation import LAB_HOSTS, SCENARIOS, generate
from sentinel.worker import process_batch


@pytest.mark.parametrize("scenario,expected", [(k, v["expected"]) for k, v in SCENARIOS.items()])
def test_every_synthetic_scenario_matches_its_contract(harness, scenario, expected):
    client, factory, _ = harness
    signin(client, "analyst")
    response = client.post(f"/api/lab/run/{scenario}", headers={"X-Sentinel-Request": "1"}, json={})
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    with factory() as db:
        assert process_batch(db) >= 1
    result = client.get(f"/api/lab/runs/{run_id}")
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["complete"]
    assert data["expected"] == sorted(expected)
    assert data["recall"] == 1, data
    assert data["false_positives"] == 0, data
    assert data["precision"] == 1


def test_defender_remediation_failure_scenario_preserves_alert_evidence(harness):
    client, factory, _ = harness
    signin(client, "analyst")
    response = client.post("/api/lab/run/defender_remediation_failure", headers={"X-Sentinel-Request": "1"}, json={})
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    sensor_id = "lab-" + run_id

    with factory() as db:
        assert process_batch(db) == 1
        event = db.scalar(select(Event).where(Event.sensor_id == sensor_id))
        assert event is not None
        assert event.source == "edr"
        assert event.event_type == "edr_alert"
        assert event.simulation is True
        assert event.payload["operation"] == "windows_defender_event_id:1118"
        assert event.payload["outcome"] == "remediation_failed"
        alert = db.scalar(
            select(Alert).join(Incident).where(Incident.simulation.is_(True), Alert.rule_id == "edr_remediation_failed")
        )
        assert alert is not None
        assert event.id in alert.evidence_ids

    result = client.get(f"/api/lab/runs/{run_id}")
    assert result.status_code == 200, result.text
    data = result.json()
    assert data["complete"]
    assert data["detected"] == ["edr_alert", "edr_remediation_failed"]
    assert data["precision"] == 1
    assert data["recall"] == 1
    assert data["false_positives"] == 0


def test_blocked_inbound_probe_alert_cites_distinct_firewall_evidence(harness):
    client, factory, _ = harness
    signin(client, "analyst")
    queued = client.post("/api/lab/run/blocked_inbound_probe", headers={"X-Sentinel-Request": "1"}, json={})
    assert queued.status_code == 202, queued.text
    run_id = queued.json()["run_id"]
    with factory() as db:
        assert process_batch(db) == 8
        events = list(db.scalars(select(Event).where(Event.sensor_id == f"lab-{run_id}")))
        alert = db.scalar(
            select(Alert).join(Incident).where(Incident.simulation.is_(True), Alert.rule_id == "inbound_blocked_probe")
        )
        assert alert is not None
        assert len({event.payload["dst_port"] for event in events}) == 8
        assert set(alert.evidence_ids) == {event.id for event in events}
        assert alert.technique == "T1046"
        assert all(event.payload["operation"] == "windows_firewall:drop:receive" for event in events)

    result = client.get(f"/api/lab/runs/{run_id}")
    assert result.status_code == 200, result.text
    assert result.json()["detected"] == ["inbound_blocked_probe"]


def test_batch_failure_keeps_events_durable_until_worker_retries(harness, monkeypatch):
    client, factory, _ = harness
    signin(client, "analyst")
    queued = client.post("/api/lab/run/credential", headers={"X-Sentinel-Request": "1"}, json={})
    assert queued.status_code == 202
    from sentinel import worker

    original = worker.process_event
    monkeypatch.setattr(worker, "process_event", lambda *_: (_ for _ in ()).throw(RuntimeError("detector fault")))
    with factory() as db:
        with pytest.raises(RuntimeError):
            process_batch(db)
        db.rollback()
        assert db.scalar(select(Event).where(Event.sensor_id == "lab-" + queued.json()["run_id"]))
    monkeypatch.setattr(worker, "process_event", original)
    with factory() as db:
        assert process_batch(db) == 1
    assert client.get("/api/lab/runs/" + queued.json()["run_id"]).json()["complete"]


def test_worker_commits_each_event_before_processing_the_next(harness, monkeypatch):
    _, factory, _ = harness
    event_ids = [str(uuid4()), str(uuid4())]
    with factory() as db:
        db.add_all(
            [
                Event(
                    id=event_id,
                    sensor_id="worker-transaction-test",
                    timestamp=now(),
                    source="network",
                    event_type="network_connection",
                    host="worker-transaction-test",
                    user=None,
                    src_ip="198.51.100.44",
                    dst_ip="203.0.113.8",
                    payload={"operation": "tcp_syn"},
                    simulation=True,
                )
                for event_id in event_ids
            ]
        )
        db.commit()

    from sentinel import worker

    def fail_second(db, event):
        if event.id == event_ids[1]:
            raise RuntimeError("second event failed")
        event.processed = True

    monkeypatch.setattr(worker, "process_event", fail_second)
    with factory() as db, pytest.raises(RuntimeError, match="second event failed"):
        process_batch(db, batch_size=2)

    with factory() as db:
        statuses = list(db.scalars(select(Event.processed).where(Event.id.in_(event_ids)).order_by(Event.seq)))
    assert statuses == [True, False]

    monkeypatch.undo()
    with factory() as db:
        assert process_batch(db, batch_size=2) == 1


def test_signed_sensor_ingest_authorization_and_replay(harness):
    client, _, _ = harness
    signin(client)
    host = "unit-test-linux-01"
    assert (
        client.post(
            "/api/assets", headers={"X-Sentinel-Request": "1"}, json={"id": host, "authorized": True}
        ).status_code
        == 201
    )
    enrollment = client.post(
        "/api/sensors", headers={"X-Sentinel-Request": "1"}, json={"id": "unit-collector", "asset_ids": [host]}
    )
    assert enrollment.status_code == 201, enrollment.text
    secret = enrollment.json()["secret"]
    body = json.dumps(
        {
            "events": [
                {
                    "id": str(uuid4()),
                    "timestamp": now().isoformat(),
                    "source": "linux_auth",
                    "event_type": "auth_success",
                    "host": host,
                    "user": "demo",
                }
            ]
        },
        separators=(",", ":"),
    ).encode()
    stamp, nonce = str(int(time.time())), "unit-test-nonce-0001"

    def sign(t, n):
        return hmac.new(secret.encode(), t.encode() + b"." + n.encode() + b"." + body, hashlib.sha256).hexdigest()

    headers = {
        "Content-Type": "application/json",
        "X-Sensor-Id": "unit-collector",
        "X-Sensor-Timestamp": stamp,
        "X-Sensor-Nonce": nonce,
        "X-Sensor-Signature": sign(stamp, nonce),
    }
    first = client.post("/api/events", content=body, headers=headers)
    assert first.status_code == 202, first.text
    replay = client.post("/api/events", content=body, headers=headers)
    assert replay.status_code == 409, replay.text
    tampered = json.loads(body)
    tampered["events"][0]["host"] = "other-host"
    bad = client.post("/api/events", json=tampered, headers={**headers, "X-Sensor-Nonce": "unit-test-nonce-0002"})
    assert bad.status_code == 401

    rotation = client.post(
        "/api/sensors/unit-collector/rotate-secret",
        headers={"X-Sentinel-Request": "1"},
        json={"reason": "scheduled_rotation", "confirmed": True},
    )
    assert rotation.status_code == 200, rotation.text
    rotated_secret = rotation.json()["secret"]
    assert rotated_secret != secret
    assert rotation.json()["invalidates_previous_secret"] is True

    old_key = client.post(
        "/api/events",
        content=body,
        headers={
            **headers,
            "X-Sensor-Nonce": "unit-test-nonce-old-key",
            "X-Sensor-Signature": sign(stamp, "unit-test-nonce-old-key"),
        },
    )
    assert old_key.status_code == 401

    new_nonce = "unit-test-nonce-new-key"
    new_signature = hmac.new(
        rotated_secret.encode(), stamp.encode() + b"." + new_nonce.encode() + b"." + body, hashlib.sha256
    ).hexdigest()
    new_key = client.post(
        "/api/events",
        content=body,
        headers={**headers, "X-Sensor-Nonce": new_nonce, "X-Sensor-Signature": new_signature},
    )
    assert new_key.status_code == 202, new_key.text


def test_sensor_rotation_requires_admin_confirmation_and_active_sensor(harness):
    client, factory, _ = harness
    host = "rotate-test-host"
    signin(client)
    assert (
        client.post(
            "/api/assets", headers={"X-Sentinel-Request": "1"}, json={"id": host, "authorized": True}
        ).status_code
        == 201
    )
    enrollment = client.post(
        "/api/sensors", headers={"X-Sentinel-Request": "1"}, json={"id": "rotate-test-sensor", "asset_ids": [host]}
    )
    assert enrollment.status_code == 201, enrollment.text
    with factory() as db:
        sensor = db.get(Sensor, "rotate-test-sensor")
        sensor.source_kind = "suricata_eve"
        sensor.source_status = "healthy"
        sensor.source_records = 10
        sensor.source_events = 3
        sensor.source_unsupported = 7
        sensor.source_rejected = 0
        sensor.source_rotation_gap = False
        sensor.source_reported_at = now()
        db.commit()

    payload = {"reason": "suspected_compromise", "confirmed": True}
    signin(client, "analyst")
    denied = client.post(
        "/api/sensors/rotate-test-sensor/rotate-secret", headers={"X-Sentinel-Request": "1"}, json=payload
    )
    assert denied.status_code == 403

    signin(client)
    not_confirmed = client.post(
        "/api/sensors/rotate-test-sensor/rotate-secret",
        headers={"X-Sentinel-Request": "1"},
        json={"reason": "suspected_compromise", "confirmed": False},
    )
    assert not_confirmed.status_code == 422
    invalid_reason = client.post(
        "/api/sensors/rotate-test-sensor/rotate-secret",
        headers={"X-Sentinel-Request": "1"},
        json={"reason": "AI said so", "confirmed": True},
    )
    assert invalid_reason.status_code == 422

    rotated = client.post(
        "/api/sensors/rotate-test-sensor/rotate-secret", headers={"X-Sentinel-Request": "1"}, json=payload
    )
    assert rotated.status_code == 200, rotated.text
    secret = rotated.json()["secret"]
    with factory() as db:
        sensor = db.get(Sensor, "rotate-test-sensor")
        assert sensor.enabled is True
        assert sensor.asset_ids == [host]
        assert sensor.last_seen is None
        assert sensor.outbox_reported_at is None
        assert sensor.source_kind is None
        assert sensor.source_status is None
        assert sensor.source_records is None
        assert sensor.source_reported_at is None
        rotated_audit = db.scalar(select(Audit).where(Audit.operation == "sensor.secret_rotated"))
        assert rotated_audit.detail["reason"] == "suspected_compromise"
        assert secret not in str(rotated_audit.detail)

    client.delete("/api/sensors/rotate-test-sensor", headers={"X-Sentinel-Request": "1"})
    revoked = client.post(
        "/api/sensors/rotate-test-sensor/rotate-secret", headers={"X-Sentinel-Request": "1"}, json=payload
    )
    assert revoked.status_code == 409


def test_sensor_rotation_stops_active_local_collectors_and_clears_desktop_autostart(harness, monkeypatch):
    client, factory, cfg = harness
    from sentinel import api

    host = "rotate-local-host"
    signin(client)
    assert (
        client.post(
            "/api/assets", headers={"X-Sentinel-Request": "1"}, json={"id": host, "authorized": True}
        ).status_code
        == 201
    )
    enrollment = client.post(
        "/api/sensors", headers={"X-Sentinel-Request": "1"}, json={"id": "rotate-local-sensor", "asset_ids": [host]}
    )
    assert enrollment.status_code == 201, enrollment.text
    with factory() as db:
        db.add(Control(id="desktop_monitor", value={"sensor_id": "rotate-local-sensor", "auto_start_on_login": True}))
        db.commit()

    stopped = []
    monkeypatch.setattr(
        api.local_sensor_manager,
        "stop",
        lambda sensor_id: stopped.append(("events", sensor_id)) or {"status": "stopping"},
    )
    monkeypatch.setattr(
        api.network_capture_manager, "stop", lambda sensor_id: stopped.append(("network", sensor_id)) or None
    )
    desktop_settings = cfg.model_copy(update={"desktop_mode": True})
    monkeypatch.setattr(api, "settings", lambda: desktop_settings)
    monkeypatch.setattr(api, "desktop_sensor_service_status", lambda: {"run": {"sensor_id": "rotate-local-sensor"}})
    cleared = []
    monkeypatch.setattr(api, "clear_desktop_sensor_service_config", lambda: cleared.append(True))

    result = client.post(
        "/api/sensors/rotate-local-sensor/rotate-secret",
        headers={"X-Sentinel-Request": "1"},
        json={"reason": "owner_change", "confirmed": True},
    )
    assert result.status_code == 200, result.text
    assert result.json()["local_collection_stop_requested"] is True
    assert stopped == [("events", "rotate-local-sensor"), ("network", "rotate-local-sensor")]
    assert cleared == [True]
    with factory() as db:
        assert db.get(Control, "desktop_monitor").value == {}


def test_analyst_and_viewer_cannot_change_protected_rules_or_assets(harness):
    client, _, _ = harness
    signin(client, "analyst")
    assert (
        client.post("/api/assets", headers={"X-Sentinel-Request": "1"}, json={"id": "unauthorized"}).status_code == 403
    )
    assert (
        client.patch(
            "/api/rules/auth_failures", headers={"X-Sentinel-Request": "1"}, json={"enabled": False, "version": 1}
        ).status_code
        == 403
    )
    client.post("/api/auth/logout", headers={"X-Sentinel-Request": "1"})
    signin(client, "viewer")
    assert client.post("/api/lab/run/credential", headers={"X-Sentinel-Request": "1"}, json={}).status_code == 403
    assert (
        client.post(
            "/api/incidents/" + str(uuid4()) + "/investigate", headers={"X-Sentinel-Request": "1"}, json={}
        ).status_code
        == 403
    )


def test_unsafe_requests_require_custom_csrf_header_and_allowed_origin(harness):
    client, _, _ = harness
    signin(client)
    assert client.post("/api/assets", json={"id": "no-token"}).status_code == 403
    assert (
        client.post(
            "/api/assets",
            headers={"X-Sentinel-Request": "1", "Origin": "https://attacker.invalid"},
            json={"id": "bad-origin"},
        ).status_code
        == 403
    )
    assert client.get("/api/health").headers["x-content-type-options"] == "nosniff"
    assert client.get("/api/auth/me").status_code == 200


def test_hmac_audit_hash_chain_detects_tampering(harness):
    _, factory, _ = harness
    with factory() as db:
        audit(db, "reviewer", "test.operation", {"password": "must never be retained", "ok": True})
        db.commit()
        result = verify_audit(db)
        assert result["valid"] and result["checked"] == 1
        item = db.scalar(select(Audit))
        assert item.detail["password"] == "[REDACTED]"
        item.detail = {"modified": True}
        db.commit()
        assert not verify_audit(db)["valid"]


def test_deterministic_investigation_never_fabricates_or_accepts_foreign_event(harness):
    from datetime import datetime

    client, factory, _ = harness
    signin(client, "analyst")
    client.post("/api/lab/run/credential", headers={"X-Sentinel-Request": "1"}, json={})
    with factory() as db:
        process_batch(db)
    incident = client.get("/api/incidents")
    lab_incidents = [i for i in incident.json() if i["simulation"]]
    assert len(lab_incidents) == 1
    response = client.post(
        "/api/incidents/" + lab_incidents[0]["id"] + "/investigate", headers={"X-Sentinel-Request": "1"}, json={}
    )
    assert response.status_code == 200, response.text
    report = response.json()["report"]
    evidence = {
        e["id"]: e["timestamp"] for e in client.get("/api/incidents/" + lab_incidents[0]["id"]).json()["events"]
    }
    assert report["observations"]
    for claim in report["observations"]:
        for citation in claim["evidence"]:
            assert citation["event_id"] in evidence
            cited = datetime.fromisoformat(citation["timestamp"].replace("Z", "+00:00"))
            observed = datetime.fromisoformat(evidence[citation["event_id"]].replace("Z", "+00:00"))
            assert cited == observed


def test_approved_automation_scores_lower_without_suppressing_rule(harness):
    from datetime import datetime

    batch = generate("automated_intrusion")

    class E:
        pass

    events = []
    for raw in batch.model_dump(mode="json")["events"]:
        e = E()
        e.timestamp = datetime.fromisoformat(raw["timestamp"].replace("Z", "+00:00"))
        e.host = raw["host"]
        e.user = raw.get("user")
        e.event_type = raw["event_type"]
        events.append(e)
    score, features = automation_score(events)
    approved, discount = automation_score(events, approved=True)
    assert (
        score >= 50
        and approved < score
        and any(f["points"] > 0 for f in features)
        and any(f["points"] < 0 for f in discount)
    )


def test_approved_multistage_activity_stays_visible_with_lower_confidence(harness):
    client, factory, _ = harness
    signin(client, "analyst")
    response = client.post("/api/lab/run/automated_intrusion", headers={"X-Sentinel-Request": "1"}, json={})
    assert response.status_code == 202, response.text
    run_id = response.json()["run_id"]
    sensor_id = "lab-" + run_id

    with factory() as db:
        first_event = db.scalar(select(Event).where(Event.sensor_id == sensor_id).order_by(Event.seq))
        assert first_event is not None and first_event.src_ip
        source_ip = first_event.src_ip
        db.add(
            Exemption(
                field="src_ip",
                value=source_ip,
                reason="Approved synthetic multi-stage scenario for policy validation",
                starts_at=now() - timedelta(days=1),
                expires_at=now() + timedelta(days=1),
            )
        )
        db.commit()

    with factory() as db:
        assert process_batch(db) > 0
        incident = db.scalar(select(Incident).where(Incident.correlation_key == f"lab:ip:{source_ip}"))
        assert incident is not None
        alerts = {alert.rule_id: alert for alert in db.scalars(select(Alert).where(Alert.incident_id == incident.id))}
        assert "recon_burst" in alerts
        assert "multi_stage_behavior" in alerts
        behavior = alerts["multi_stage_behavior"]
        assert behavior.confidence == pytest.approx(0.45)
        assert "approved automation window" in behavior.explanation
        assert incident.automation_score < 70
        assert any(feature["feature"] == "Approved automation window" for feature in incident.automation_features)


def test_fabricated_model_citation_is_rejected_with_offline_report_preserved(harness):
    client, factory, _ = harness
    signin(client, "analyst")
    response = client.post("/api/lab/run/credential", headers={"X-Sentinel-Request": "1"}, json={})
    run_id = response.json()["run_id"]
    with factory() as db:
        process_batch(db)
    with factory() as db:
        incident = db.scalar(select(Incident).where(Incident.simulation.is_(True)))

        class Fabricator:
            def investigate(self, projection):
                assert projection and set(projection[0]) == {
                    "event_id",
                    "timestamp",
                    "event_type",
                    "source",
                    "asset_ref",
                }
                alerts, events = evidence_for(db, incident.id)
                report = deterministic_report(alerts, events).model_dump(mode="json")
                report["inferences"] = [
                    {
                        "statement": "An unverified hypothesis.",
                        "evidence": [{"event_id": str(uuid4()), "timestamp": events[0].timestamp.isoformat()}],
                    }
                ]
                return report

        assert db.get(Control, run_id).value["sensor_id"].startswith("lab-")
        saved = investigate(db, incident, "analyst", Fabricator())
        assert saved.status == "provider_failed_offline_fallback"
        assert saved.provider == "offline"
        assert saved.report["inferences"] == []
        assert saved.report["observations"]


def test_container_policy_fails_closed_for_unowned_protected_and_non_simulated(harness):
    _, factory, _ = harness
    with factory() as db:
        host = LAB_HOSTS[0]
        db.add(Asset(id=host, authorized=True, protected=True))
        inc = Incident(correlation_key="lab:host:x", title="test", severity="high", simulation=True)
        db.add(inc)
        db.flush()
        event = Event(
            id=str(uuid4()),
            sensor_id="lab",
            timestamp=now(),
            received_at=now(),
            source="simulation",
            event_type="credential_access",
            host=host,
            payload={"host": host},
            simulation=True,
        )
        db.add(event)
        db.flush()
        from sentinel.models import Alert

        db.add(
            Alert(
                incident_id=inc.id,
                rule_id="credential_access",
                title="test",
                severity="high",
                confidence=0.9,
                technique="T1003",
                evidence_ids=[event.id],
                explanation="observed",
            )
        )
        db.flush()
        principal = Principal("responder", "responder", "responder")
        data = type(
            "Input",
            (),
            {
                "incident_id": UUID(inc.id),
                "action_type": "quarantine_endpoint",
                "target": host,
                "reason": "test protected target",
                "duration_minutes": 30,
            },
        )()
        action = Action(
            incident_id=inc.id,
            action_type=data.action_type,
            target=data.target,
            reason=data.reason,
            requested_by=principal.id,
            approvals=[],
            status="pending",
            mode="simulation",
            expires_at=now() + timedelta(minutes=30),
        )
        with pytest.raises(HTTPException, match="Protected"):
            policy(db, action)
        db.get(Asset, host).protected = False
        with pytest.raises(HTTPException, match="explicitly authorized"):
            action.target = "not-enrolled"
            policy(db, action)
        action.target = host
        action.mode = "live"
        with pytest.raises(HTTPException, match="Live response disabled or unsupported"):
            policy(db, action)


def test_live_firewall_verification_requires_local_opt_in_two_approvers_and_confirmed_rollback(monkeypatch, harness):
    from sentinel import api, response

    client, factory, cfg = harness
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43827",
            "desktop_control_token": "x" * 40,
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(response, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(api, "require_local_desktop", lambda _request: None)
    monkeypatch.setattr(api.windows_firewall, "supported", lambda: True)
    calls = []
    monkeypatch.setattr(
        api.windows_firewall,
        "request_block",
        lambda action_id, target, expires_at: (
            calls.append(("block", action_id, target, expires_at))
            or {
                "status": "requested",
                "adapter": "windows_firewall",
                "message": "Windows accepted the fixed Firewall request; state is unverified.",
                "expires_at": expires_at.isoformat(),
                "rollback_supported": True,
            }
        ),
    )
    monkeypatch.setattr(
        api.windows_firewall,
        "request_rollback",
        lambda action_id: (
            calls.append(("rollback", action_id))
            or {
                "status": "requested",
                "adapter": "windows_firewall",
                "message": "Windows accepted the fixed rule-removal request; state is unverified.",
                "rollback_supported": True,
            }
        ),
    )
    verifications = [
        {
            "state": "rules_verified",
            "inbound_rule": "verified",
            "outbound_rule": "verified",
            "expiry_task": "verified",
            "scope": "Local configuration only; traffic enforcement is not guaranteed.",
        },
        {
            "state": "clear",
            "inbound_rule": "missing",
            "outbound_rule": "missing",
            "expiry_task": "missing",
            "scope": "Local configuration only; traffic enforcement is not guaranteed.",
        },
    ]
    monkeypatch.setattr(
        api.windows_firewall,
        "verify",
        lambda action_id, target, expires_at: (
            calls.append(("verify", action_id, target, expires_at)) or verifications.pop(0)
        ),
    )
    target = "8.8.8.8"
    with factory() as db:
        asset = Asset(id=target, kind="ip", authorized=True)
        incident = Incident(correlation_key=f"lab:ip:{target}", title="Firewall response test", severity="high")
        db.add_all([asset, incident])
        db.flush()
        evidence = Event(
            id=str(uuid4()),
            sensor_id="firewall-response-test",
            timestamp=now(),
            received_at=now(),
            source="network",
            event_type="network_connection",
            host=LAB_HOSTS[0],
            src_ip=target,
            dst_ip=target,
            payload={"host": LAB_HOSTS[0], "src_ip": target, "dst_ip": target},
            simulation=False,
        )
        db.add(evidence)
        db.flush()
        db.add(
            Alert(
                incident_id=incident.id,
                rule_id="recon_burst",
                title="Network behavior",
                severity="high",
                confidence=0.9,
                technique="T1046",
                evidence_ids=[evidence.id],
                explanation="Evidence-linked IP for the controlled API test.",
            )
        )
        db.commit()

    headers = {"X-Sentinel-Request": "1"}
    signin(client, "analyst")
    proposed = client.post(
        "/api/actions",
        headers=headers,
        json={
            "incident_id": incident.id,
            "action_type": "block_ip",
            "target": target,
            "reason": "Reviewed external address linked to confirmed suspicious activity.",
            "duration_minutes": 30,
        },
    )
    assert proposed.status_code == 201, proposed.text
    action = proposed.json()
    assert action["mode"] == "simulation"

    client.post("/api/auth/logout", headers=headers)
    signin(client, "admin")
    enabled = client.post(
        "/api/response/live-firewall",
        headers=headers,
        json={"enabled": True, "reason": "Enable the reviewed local Firewall response pilot.", "confirmed": True},
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json() == {"enabled": True, "mode": "live_firewall"}
    assert client.get("/api/overview").json()["live_firewall_enabled"] is True

    client.post("/api/auth/logout", headers=headers)
    signin(client, "analyst")
    live_proposal = client.post(
        "/api/actions",
        headers=headers,
        json={
            "incident_id": incident.id,
            "action_type": "block_ip",
            "target": target,
            "reason": "Review and temporarily block the evidence-linked public IP.",
            "duration_minutes": 30,
        },
    )
    assert live_proposal.status_code == 201, live_proposal.text
    live_action_id = live_proposal.json()["id"]
    assert live_proposal.json()["mode"] == "live"
    assert calls == []

    client.post("/api/auth/logout", headers=headers)
    signin(client, "responder")
    first = client.post(f"/api/actions/{live_action_id}/approve", headers=headers)
    assert first.status_code == 200 and first.json()["status"] == "pending"
    assert calls == []

    client.post("/api/auth/logout", headers=headers)
    signin(client, "admin")
    second = client.post(f"/api/actions/{live_action_id}/approve", headers=headers)
    assert second.status_code == 200 and second.json()["status"] == "approved"
    assert calls == []
    with factory() as db:
        assert db.get(Action, live_action_id).executed_at is None
    stopped = client.post(
        "/api/emergency-stop",
        headers=headers,
        json={"enabled": True, "reason": "Pause Firewall requests during the authorization test."},
    )
    assert stopped.status_code == 200

    client.post("/api/auth/logout", headers=headers)
    signin(client, "responder")
    denied = client.post(f"/api/actions/{live_action_id}/execute", headers=headers)
    assert denied.status_code == 409
    assert calls == []

    client.post("/api/auth/logout", headers=headers)
    signin(client, "admin")
    released = client.post(
        "/api/emergency-stop",
        headers=headers,
        json={"enabled": False, "reason": "Resume reviewed Firewall requests after the authorization test."},
    )
    assert released.status_code == 200
    client.post("/api/auth/logout", headers=headers)
    signin(client, "responder")
    executed = client.post(f"/api/actions/{live_action_id}/execute", headers=headers)
    assert executed.status_code == 200, executed.text
    assert executed.json()["status"] == "requested"
    assert executed.json()["result"]["adapter"] == "windows_firewall"
    assert calls[0][:3] == ("block", live_action_id, target)
    assert 0 < (calls[0][3] - now()).total_seconds() <= 1800
    with factory() as db:
        assert db.get(Action, live_action_id).executed_at is not None

    client.post("/api/auth/logout", headers=headers)
    signin(client, "analyst")
    unauthorized = client.post(f"/api/actions/{live_action_id}/verify", headers=headers)
    assert unauthorized.status_code == 403
    assert len(calls) == 1

    client.post("/api/auth/logout", headers=headers)
    signin(client, "responder")
    verified = client.post(f"/api/actions/{live_action_id}/verify", headers=headers)
    assert verified.status_code == 200, verified.text
    assert verified.json()["status"] == "rules_verified"
    assert verified.json()["result"]["verification"]["state"] == "rules_verified"
    assert calls[1][:3] == ("verify", live_action_id, target)

    rolled_back = client.post(f"/api/actions/{live_action_id}/rollback", headers=headers)
    assert rolled_back.status_code == 200, rolled_back.text
    assert rolled_back.json()["status"] == "rollback_requested"
    assert calls[2] == ("rollback", live_action_id)

    confirmed = client.post(f"/api/actions/{live_action_id}/verify", headers=headers)
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["status"] == "rolled_back"
    assert confirmed.json()["result"]["verification"]["state"] == "clear"
    assert "are absent" in confirmed.json()["result"]["rollback_verification"]
    assert calls[3][:3] == ("verify", live_action_id, target)


def test_live_firewall_policy_rejects_private_ip_even_when_approved(monkeypatch, harness):
    from sentinel import response

    _, factory, cfg = harness
    desktop_cfg = cfg.model_copy(update={"desktop_mode": True})
    monkeypatch.setattr(response, "settings", lambda: desktop_cfg)
    monkeypatch.setattr(response.windows_firewall, "supported", lambda: True)
    with factory() as db:
        control = db.get(Control, "write")
        control.value = {"live_firewall_enabled": True}
        private_ip = "192.168.1.20"
        db.add(Asset(id=private_ip, kind="ip", authorized=True))
        incident = Incident(correlation_key="test:private-ip", title="Private IP", severity="high")
        db.add(incident)
        db.flush()
        event = Event(
            id=str(uuid4()),
            sensor_id="private-ip-test",
            timestamp=now(),
            received_at=now(),
            source="network",
            event_type="network_connection",
            host=LAB_HOSTS[0],
            dst_ip=private_ip,
            payload={"host": LAB_HOSTS[0], "dst_ip": private_ip},
            simulation=False,
        )
        db.add(event)
        db.flush()
        action = Action(
            incident_id=incident.id,
            action_type="block_ip",
            target=private_ip,
            reason="Check that private addresses are blocked by the live policy.",
            requested_by="analyst",
            approvals=[],
            status="pending",
            mode="live",
            expires_at=now() + timedelta(minutes=30),
        )
        with pytest.raises(HTTPException, match="globally routable"):
            policy(db, action)


def test_high_impact_requires_two_independent_approvers_and_rollback(harness):
    _, factory, _ = harness
    with factory() as db:
        host = LAB_HOSTS[0]
        db.add(Asset(id=host, authorized=True))
        incident = Incident(correlation_key="lab:ip:test", title="test", severity="high", simulation=True)
        db.add(incident)
        db.flush()
        event = Event(
            id=str(uuid4()),
            sensor_id="lab",
            timestamp=now(),
            received_at=now(),
            source="simulation",
            event_type="auth_failure",
            host=host,
            payload={"host": host},
            simulation=True,
        )
        db.add(event)
        db.flush()
        from sentinel.models import Alert

        db.add(
            Alert(
                incident_id=incident.id,
                rule_id="auth_failures",
                title="test",
                severity="high",
                confidence=0.9,
                technique="T1110",
                evidence_ids=[event.id],
                explanation="test",
            )
        )
        db.flush()
        requester = Principal("a", "analyst", "analyst")
        one = Principal("b", "b", "responder")
        two = Principal("c", "c", "admin")
        proposal = Action(
            incident_id=incident.id,
            action_type="disable_account",
            target=host,
            reason="authorized defensive test",
            requested_by="a",
            approvals=[],
            status="pending",
            mode="simulation",
            expires_at=now() + timedelta(minutes=30),
        )
        # A host is an invalid target type for account disable; use an enrolled incident identity instead.
        db.add(Asset(id="lab-user-test", kind="account", authorized=True))
        event.user = "lab-user-test"
        proposal.target = "lab-user-test"
        db.flush()
        with pytest.raises(HTTPException, match="independent"):
            approve(db, proposal, requester)
        first = approve(db, proposal, one)
        assert first.status == "pending" and len(first.approvals) == 1
        second = approve(db, proposal, two)
        assert second.status == "simulated" and len(second.approvals) == 2
        from sentinel.response import rollback

        assert rollback(db, proposal, "b").status == "rolled_back"

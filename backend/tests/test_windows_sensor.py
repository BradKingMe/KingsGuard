import hashlib
import hmac
import json
import ssl
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import signin
from cryptography.fernet import Fernet
from sqlalchemy import select

from sentinel.adapters.windows import normalize_windows_record
from sentinel.adapters.windows_firewall import normalize_firewall_record
from sentinel.models import Audit, Sensor, SensorPairingToken, now
from sentinel.rules import direct_matches
from sentinel.security import digest
from sentinel.telemetry_spool import EncryptedEventSpool, TelemetrySpoolCorrupt, TelemetrySpoolFull
from sentinel.windows_sensor import (
    collect_once,
    emit_service_status,
    exchange_pairing_token,
    load_state,
    reader_environment,
    save_state,
    sensor_headers,
    tls_context,
    validate_configuration,
)


def record(channel="Security", event_id=4625, record_id=94, **data):
    return {
        "channel": channel,
        "event_id": event_id,
        "record_id": record_id,
        "time_created": "2026-11-18T10:00:00.0000000Z",
        "computer": "workstation-7.example.test",
        "event_data": data,
    }


def test_normalization_maps_auth_failure_and_stable_evidence_id():
    raw = record("Security", 4625, 94, TargetUserName="alice", IpAddress="192.0.2.8", LogonType="3")
    first = normalize_windows_record(raw, "asset-7")
    second = normalize_windows_record(raw, "asset-7")
    assert first == second
    assert first["source"] == "windows"
    assert first["event_type"] == "auth_failure"
    assert first["outcome"] == "failure"
    assert first["host"] == "asset-7"
    assert first["user"] == "alice"
    assert first["src_ip"] == "192.0.2.8"
    assert first["command_line"] is None


def test_normalization_filters_unknown_events_and_sanitizes_untrusted_fields():
    assert normalize_windows_record(record("Security", 9999), "asset-7") is None
    assert normalize_windows_record(record("Unknown", 4625), "asset-7") is None
    event = normalize_windows_record(record("Security", 4625, TargetUserName=" alice\r\n", IpAddress="-"), "asset-7")
    assert event["user"] == "alice"
    assert event["src_ip"] is None


def test_defender_events_use_only_vetted_event_id_and_create_specific_alert_rules():
    channel = "Microsoft-Windows-Windows Defender/Operational"
    cases = [
        (1116, "detected", None),
        (1117, "remediated", None),
        (1118, "remediation_failed", "edr_remediation_failed"),
        (1119, "critical_error", "edr_engine_error"),
        (1122, "audit", "edr_policy_audit"),
        (5001, "protection_disabled", "edr_protection_disabled"),
        (5008, "engine_error", "edr_engine_error"),
    ]
    for event_id, outcome, special_rule in cases:
        normalized = normalize_windows_record(
            record(channel, event_id, event_id, TargetUserName="untrusted-user", IpAddress="198.51.100.44"),
            "asset-7",
        )
        assert normalized["source"] == "edr"
        assert normalized["event_type"] == "edr_alert"
        assert normalized["operation"] == f"windows_defender_event_id:{event_id}"
        assert normalized["outcome"] == outcome
        assert normalized["user"] is None and normalized["src_ip"] is None
        assert normalized["process"] is None and normalized["command_line"] is None
        matched = direct_matches(SimpleNamespace(event_type=normalized["event_type"], payload=normalized))
        assert "edr_alert" in matched
        if special_rule:
            assert special_rule in matched


def test_defender_normalizer_rejects_unknown_event_ids():
    assert normalize_windows_record(record("Microsoft-Windows-Windows Defender/Operational", 1337), "asset-7") is None


def test_normalization_maps_sysmon_network_dns_and_persistence():
    network = normalize_windows_record(
        record(
            "Microsoft-Windows-Sysmon/Operational",
            3,
            Image="C:\\Windows\\System32\\curl.exe",
            SourceIp="192.0.2.7",
            DestinationIp="198.51.100.4",
            DestinationPort="443",
        ),
        "asset-7",
    )
    dns = normalize_windows_record(
        record("Microsoft-Windows-Sysmon/Operational", 22, QueryName="example.test"), "asset-7"
    )
    persistence = normalize_windows_record(record("Microsoft-Windows-Sysmon/Operational", 13), "asset-7")
    assert network["source"] == "sysmon" and network["event_type"] == "network_connection"
    assert network["dst_port"] == 443 and network["dst_ip"] == "198.51.100.4"
    assert dns["event_type"] == "dns_query" and dns["domain"] == "example.test"
    assert persistence["event_type"] == "persistence"


def test_firewall_adapter_preserves_action_and_direction_for_inbound_probe_rule():
    fields = ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "path"]
    current_time = datetime.now().astimezone()
    timestamp = (current_time - timedelta(seconds=2)).strftime("%Y-%m-%d %H:%M:%S")

    def normalize(action, direction):
        line = f"{timestamp} {action} TCP 198.51.100.8 192.0.2.9 50000 445 {direction}"
        return normalize_firewall_record(
            line, fields, "Local", "asset-7", "firewall-log-id", 128, current_time=current_time
        )

    inbound_drop = normalize("DROP", "RECEIVE")
    outbound_drop = normalize("DROP", "SEND")
    inbound_allow = normalize("ALLOW", "RECEIVE")

    assert inbound_drop["source"] == "firewall"
    assert inbound_drop["operation"] == "windows_firewall:drop:receive"
    assert inbound_drop["outcome"] == "blocked"
    assert outbound_drop["operation"] == "windows_firewall:drop:send"
    assert inbound_allow["operation"] == "windows_firewall:allow:receive"
    assert inbound_allow["outcome"] == "allowed"


def test_normalization_omits_command_line_unless_explicitly_enabled():
    raw = record("Security", 4688, NewProcessName="C:\\Windows\\cmd.exe", ProcessCommandLine="cmd /c whoami")
    assert normalize_windows_record(raw, "asset-7")["command_line"] is None
    assert normalize_windows_record(raw, "asset-7", include_command_line=True)["command_line"] == "cmd /c whoami"


def test_sensor_headers_sign_exact_bytes_and_include_replay_nonce():
    body = b'{"events":[]}'
    headers = sensor_headers("sensor-7", "a" * 40, body, timestamp=123, nonce="n" * 36)
    expected = hmac.new(b"a" * 40, b"123." + b"n" * 36 + b"." + body, hashlib.sha256).hexdigest()
    assert headers["X-Sensor-Signature"] == expected
    assert headers["X-Sensor-Id"] == "sensor-7"
    assert headers["X-Sensor-Nonce"] == "n" * 36


def test_transport_and_scope_validation_rejects_cleartext_external_and_bad_targets():
    warning = validate_configuration("http://127.0.0.1:8000", "sensor-7", "asset-7", "s" * 40, ["Security"])
    assert warning is None
    assert (
        validate_configuration("https://collector.example.test", "sensor-7", "asset-7", "s" * 40, ["Security"]) is None
    )
    with pytest.raises(ValueError, match="HTTPS"):
        validate_configuration("http://collector.example.test", "sensor-7", "asset-7", "s" * 40, ["Security"])
    with pytest.raises(ValueError, match="Asset"):
        validate_configuration("http://localhost:8000", "sensor-7", "../other", "s" * 40, ["Security"])
    with pytest.raises(ValueError, match="channels"):
        validate_configuration("http://localhost:8000", "sensor-7", "asset-7", "s" * 40, ["Security", "Security"])


def test_remote_sensor_can_add_private_ca_without_disabling_tls_verification(tmp_path):
    from certifi import where

    bundle = Path(where())
    context = tls_context(bundle)

    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert (
        validate_configuration(
            "https://collector.example.test",
            "sensor-7",
            "asset-7",
            "s" * 40,
            ["Security"],
            ca_bundle=bundle,
        )
        is None
    )

    invalid_bundle = tmp_path / "invalid-ca.pem"
    invalid_bundle.write_text("not a PEM certificate", encoding="ascii")
    with pytest.raises(ssl.SSLError):
        tls_context(invalid_bundle)


def test_cursor_is_atomic_and_bound_to_its_enrolled_sensor(tmp_path: Path):
    path = tmp_path / "cursor.json"
    state = load_state(path, "sensor-7", "asset-7")
    state["record_ids"]["Security"] = 123
    save_state(path, state)
    assert json.loads(path.read_text(encoding="utf-8"))["record_ids"]["Security"] == 123
    assert not path.with_name("cursor.json.tmp").exists()
    with pytest.raises(RuntimeError, match="different sensor or asset"):
        load_state(path, "sensor-other", "asset-7")


def test_cursor_advances_only_after_signed_batch_is_accepted(tmp_path: Path, monkeypatch):
    import sentinel.windows_sensor as sensor

    raw = record("Security", 4625, 130, TargetUserName="alice", IpAddress="192.0.2.9")
    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([raw], 130, False, False))
    path = tmp_path / "cursor.json"

    class Accepted:
        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "queued", "accepted": 1, "duplicates": 0}

    class Client:
        def post(self, url, content, headers):
            assert url == "http://127.0.0.1:8000/api/events"
            assert headers["X-Sensor-Id"] == "sensor-7"
            assert json.loads(content)["events"][0]["host"] == "asset-7"
            return Accepted()

    result = collect_once(
        Client(), "http://127.0.0.1:8000", "sensor-7", "asset-7", "s" * 40, ["Security"], path, 5, False
    )
    assert result["sent"] == 1
    assert load_state(path, "sensor-7", "asset-7")["record_ids"]["Security"] == 130


def test_cursor_is_not_advanced_when_the_api_rejects_the_batch(tmp_path: Path, monkeypatch):
    import sentinel.windows_sensor as sensor

    raw = record("Security", 4625, 131, TargetUserName="alice")
    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([raw], 131, False, False))

    class Rejected:
        def raise_for_status(self):
            raise RuntimeError("simulated API refusal")

    class Client:
        def post(self, *args, **kwargs):
            return Rejected()

    path = tmp_path / "cursor.json"
    with pytest.raises(RuntimeError, match="simulated API refusal"):
        collect_once(Client(), "http://127.0.0.1:8000", "sensor-7", "asset-7", "s" * 40, ["Security"], path, 5, False)
    assert not path.exists()


def test_spool_outage_persists_events_before_advancing_cursor_then_replays_on_recovery(tmp_path, monkeypatch):
    import httpx

    import sentinel.windows_sensor as sensor

    raw = record("Security", 4625, 130, TargetUserName="alice", IpAddress="192.0.2.9")
    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([raw], 130, False, False))
    cipher = Fernet(Fernet.generate_key())
    spool = EncryptedEventSpool(
        tmp_path / "outbox",
        "sensor-7",
        "asset-7",
        protect=cipher.encrypt,
        unprotect=cipher.decrypt,
    )
    state_path = tmp_path / "cursor.json"

    class Client:
        def __init__(self, fail):
            self.fail = fail
            self.calls = 0

        def post(self, url, content, headers):
            self.calls += 1
            assert url.endswith("/api/events")
            assert headers["X-Sensor-Id"] == "sensor-7"
            if self.fail:
                self.fail = False
                raise httpx.ConnectError("offline")

            class Accepted:
                def raise_for_status(self):
                    pass

                def json(self):
                    return {"status": "queued", "accepted": 1, "duplicates": 0}

            return Accepted()

    client = Client(fail=True)
    first = collect_once(
        client,
        "http://127.0.0.1:8000",
        "sensor-7",
        "asset-7",
        "s" * 40,
        ["Security"],
        state_path,
        5,
        False,
        spool=spool,
    )
    assert first["delivery_error"] == "connecterror"
    assert first["queued_events"] == 1
    assert load_state(state_path, "sensor-7", "asset-7")["record_ids"]["Security"] == 130

    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([], 130, False, False))
    recovered = collect_once(
        Client(fail=False),
        "http://127.0.0.1:8000",
        "sensor-7",
        "asset-7",
        "s" * 40,
        ["Security"],
        state_path,
        5,
        False,
        spool=spool,
    )
    assert recovered["sent"] == 1
    assert recovered["queued_events"] == 0
    assert spool.stats()["batches"] == 0


def test_service_status_emits_only_bounded_outbox_metrics(monkeypatch, capsys):
    monkeypatch.setenv("SENTINEL_SENSOR_SERVICE_STATUS", "1")

    class Spool:
        def stats(self):
            return {"events": 12, "bytes": 4096, "capacity_bytes": 67108864, "batches": 2}

    emit_service_status(Spool(), result={"delivery_error": "http_503"})

    payload = json.loads(capsys.readouterr().out)
    assert payload == {
        "status": "running",
        "last_send_error": "http_503",
        "outbox_error": None,
        "outbox_events": 12,
        "outbox_bytes": 4096,
        "outbox_capacity_bytes": 67108864,
        "outbox_batches": 2,
    }


def test_spool_capacity_failure_leaves_the_source_cursor_unadvanced(tmp_path, monkeypatch):
    import sentinel.windows_sensor as sensor

    raw = record("Security", 4625, 130, TargetUserName="alice")
    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([raw], 130, False, False))
    cipher = Fernet(Fernet.generate_key())
    spool = EncryptedEventSpool(
        tmp_path / "outbox",
        "sensor-7",
        "asset-7",
        max_bytes=1,
        protect=cipher.encrypt,
        unprotect=cipher.decrypt,
    )
    state_path = tmp_path / "cursor.json"

    with pytest.raises(TelemetrySpoolFull):
        collect_once(
            None,
            "http://127.0.0.1:8000",
            "sensor-7",
            "asset-7",
            "s" * 40,
            ["Security"],
            state_path,
            5,
            False,
            spool=spool,
        )
    assert not state_path.exists()
    assert spool.stats()["events"] == 0


def test_cursor_recovers_when_the_event_log_record_id_resets(tmp_path: Path, monkeypatch):
    import sentinel.windows_sensor as sensor

    monkeypatch.setattr(sensor, "read_windows_records", lambda *args, **kwargs: ([], 3, False, True))
    path = tmp_path / "cursor.json"
    state = load_state(path, "sensor-7", "asset-7")
    state["record_ids"]["Security"] = 900
    save_state(path, state)
    result = collect_once(None, "http://127.0.0.1:8000", "sensor-7", "asset-7", "s" * 40, ["Security"], path, 5, False)
    assert result["channels"]["Security"]["record_id_reset"] is True
    assert load_state(path, "sensor-7", "asset-7")["record_ids"]["Security"] == 3


def test_signed_heartbeat_updates_sensor_health_and_rejects_replay(harness):
    from sentinel.windows_sensor import sensor_headers

    client, _, _ = harness
    login = client.post(
        "/api/auth/login",
        headers={"X-Sentinel-Request": "1"},
        json={"username": "admin", "password": "local-integration-password-long-enough"},
    )
    assert login.status_code == 200
    headers = {"X-Sentinel-Request": "1"}
    asset = client.post("/api/assets", headers=headers, json={"id": "sensor-host", "authorized": True})
    assert asset.status_code == 201
    enrolled = client.post("/api/sensors", headers=headers, json={"id": "sensor-7", "asset_ids": ["sensor-host"]})
    assert enrolled.status_code == 201
    body = b"{}"
    signed = sensor_headers("sensor-7", enrolled.json()["secret"], body, nonce="r" * 36)
    heartbeat = client.post("/api/sensors/heartbeat", content=body, headers=signed)
    assert heartbeat.status_code == 200
    assert heartbeat.json()["sensor_id"] == "sensor-7"
    assert heartbeat.json()["status"] == "ok"
    assert client.post("/api/sensors/heartbeat", content=body, headers=signed).status_code == 409


def test_signed_heartbeat_reports_bounded_outbox_health_to_sensor_inventory(harness):
    from sentinel.windows_sensor import sensor_headers

    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    assert (
        client.post("/api/assets", headers=headers, json={"id": "sensor-host", "authorized": True}).status_code == 201
    )
    enrolled = client.post("/api/sensors", headers=headers, json={"id": "sensor-queue", "asset_ids": ["sensor-host"]})
    assert enrolled.status_code == 201
    payload = {
        "outbox_events": 2048,
        "outbox_bytes": 8 * 1024 * 1024,
        "outbox_capacity_bytes": 64 * 1024 * 1024,
        "outbox_batches": 17,
        "outbox_error": "spool_full",
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    signed = sensor_headers("sensor-queue", enrolled.json()["secret"], body, nonce="q" * 36)
    response = client.post("/api/sensors/heartbeat", content=body, headers=signed)
    assert response.status_code == 200
    row = next(
        sensor for sensor in client.get("/api/sensors", headers=headers).json() if sensor["id"] == "sensor-queue"
    )
    assert row["outbox_events"] == 2048
    assert row["outbox_bytes"] == 8 * 1024 * 1024
    assert row["outbox_capacity_bytes"] == 64 * 1024 * 1024
    assert row["outbox_batches"] == 17
    assert row["outbox_error"] == "spool_full"
    assert row["outbox_reported_at"] is not None

    # An older authenticated collector can still use the empty heartbeat body.
    legacy_body = b"{}"
    legacy_signed = sensor_headers("sensor-queue", enrolled.json()["secret"], legacy_body, nonce="l" * 36)
    assert client.post("/api/sensors/heartbeat", content=legacy_body, headers=legacy_signed).status_code == 200
    refreshed = next(
        sensor for sensor in client.get("/api/sensors", headers=headers).json() if sensor["id"] == "sensor-queue"
    )
    assert refreshed["outbox_events"] == 2048


def test_signed_suricata_heartbeat_reports_bounded_source_health(harness):
    from sentinel.windows_sensor import sensor_headers

    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    asset = client.post(
        "/api/assets",
        headers=headers,
        json={"id": "home-sensor-host", "kind": "network_sensor", "authorized": True},
    )
    assert asset.status_code == 201, asset.text
    enrolled = client.post(
        "/api/sensors", headers=headers, json={"id": "suricata-home", "asset_ids": ["home-sensor-host"]}
    )
    assert enrolled.status_code == 201, enrolled.text
    payload = {
        "outbox_events": 3,
        "outbox_bytes": 2048,
        "outbox_capacity_bytes": 64 * 1024 * 1024,
        "outbox_batches": 1,
        "outbox_error": None,
        "source_kind": "suricata_eve",
        "source_status": "degraded",
        "source_records": 12,
        "source_events": 3,
        "source_unsupported": 8,
        "source_rejected": 1,
        "source_rotation_gap": True,
        "source_error": "rotation_gap",
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    signed = sensor_headers("suricata-home", enrolled.json()["secret"], body, nonce="s" * 36)
    response = client.post("/api/sensors/heartbeat", content=body, headers=signed)
    assert response.status_code == 200, response.text
    row = next(
        sensor for sensor in client.get("/api/sensors", headers=headers).json() if sensor["id"] == "suricata-home"
    )
    assert row["source_kind"] == "suricata_eve"
    assert row["source_status"] == "degraded"
    assert row["source_records"] == 12
    assert row["source_events"] == 3
    assert row["source_unsupported"] == 8
    assert row["source_rejected"] == 1
    assert row["source_rotation_gap"] is True
    assert row["source_error"] == "rotation_gap"
    assert row["source_reported_at"] is not None
    assert row["outbox_events"] == 3


def test_source_health_requires_complete_bounded_counters_and_network_sensor_scope(harness):
    from sentinel.windows_sensor import sensor_headers

    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    client.post("/api/assets", headers=headers, json={"id": "ordinary-host", "authorized": True})
    enrolled = client.post(
        "/api/sensors", headers=headers, json={"id": "ordinary-sensor", "asset_ids": ["ordinary-host"]}
    )
    payload = {
        "source_kind": "suricata_eve",
        "source_status": "healthy",
        "source_records": 1,
        "source_events": 1,
        "source_unsupported": 0,
        "source_rejected": 0,
        "source_rotation_gap": False,
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    signed = sensor_headers("ordinary-sensor", enrolled.json()["secret"], body, nonce="e" * 36)
    response = client.post("/api/sensors/heartbeat", content=body, headers=signed)
    assert response.status_code == 403

    incomplete = b'{"source_kind":"suricata_eve","source_status":"healthy"}'
    signed_incomplete = sensor_headers("ordinary-sensor", enrolled.json()["secret"], incomplete, nonce="i" * 36)
    response = client.post("/api/sensors/heartbeat", content=incomplete, headers=signed_incomplete)
    assert response.status_code == 422

    over_limit = payload | {"source_records": 1_000_001}
    over_limit_body = json.dumps(over_limit, separators=(",", ":"), sort_keys=True).encode()
    signed_over_limit = sensor_headers("ordinary-sensor", enrolled.json()["secret"], over_limit_body, nonce="o" * 36)
    assert client.post("/api/sensors/heartbeat", content=over_limit_body, headers=signed_over_limit).status_code == 422


def test_signed_heartbeat_rejects_invalid_outbox_metrics(harness):
    from sentinel.windows_sensor import sensor_headers

    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    client.post("/api/assets", headers=headers, json={"id": "sensor-host", "authorized": True})
    enrolled = client.post("/api/sensors", headers=headers, json={"id": "sensor-invalid", "asset_ids": ["sensor-host"]})
    payload = {
        "outbox_events": 1,
        "outbox_bytes": 2,
        "outbox_capacity_bytes": 1,
        "outbox_batches": 1,
        "unapproved_field": "must be rejected",
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    signed = sensor_headers("sensor-invalid", enrolled.json()["secret"], body, nonce="i" * 36)
    assert client.post("/api/sensors/heartbeat", content=body, headers=signed).status_code == 422
    error_only = b'{"outbox_error":"spool_corrupt"}'
    error_signed = sensor_headers("sensor-invalid", enrolled.json()["secret"], error_only, nonce="e" * 36)
    assert client.post("/api/sensors/heartbeat", content=error_only, headers=error_signed).status_code == 200
    row = next(
        sensor for sensor in client.get("/api/sensors", headers=headers).json() if sensor["id"] == "sensor-invalid"
    )
    assert row["outbox_events"] is None
    assert row["outbox_error"] == "spool_corrupt"


def test_sensor_heartbeat_outbox_status_sanitizes_spool_errors():
    from sentinel.windows_sensor import heartbeat_outbox_status

    class BrokenSpool:
        @staticmethod
        def stats():
            raise TelemetrySpoolCorrupt("sensitive path and event payload must not be forwarded")

    assert heartbeat_outbox_status(BrokenSpool()) == {
        "outbox_events": None,
        "outbox_bytes": None,
        "outbox_capacity_bytes": None,
        "outbox_batches": None,
        "outbox_error": "spool_corrupt",
    }


def test_send_heartbeat_signs_only_bounded_outbox_counters():
    from sentinel.windows_sensor import send_heartbeat

    class Response:
        def raise_for_status(self):
            return None

        @staticmethod
        def json():
            return {"status": "ok", "sensor_id": "sensor-7"}

    class Client:
        def post(self, url, *, content, headers):
            assert url == "https://collector.example/api/sensors/heartbeat"
            expected = {"outbox_events": 6, "outbox_bytes": 900, "outbox_capacity_bytes": 67108864, "outbox_batches": 2}
            assert json.loads(content) == expected
            assert (
                headers["X-Sensor-Signature"]
                == hmac.new(
                    b"s" * 40,
                    headers["X-Sensor-Timestamp"].encode() + b"." + headers["X-Sensor-Nonce"].encode() + b"." + content,
                    hashlib.sha256,
                ).hexdigest()
            )
            return Response()

    send_heartbeat(
        Client(),
        "https://collector.example",
        "sensor-7",
        "s" * 40,
        outbox={"outbox_events": 6, "outbox_bytes": 900, "outbox_capacity_bytes": 67108864, "outbox_batches": 2},
    )


def test_sensor_sends_initial_heartbeat_before_first_collection(tmp_path, monkeypatch):
    import sentinel.windows_sensor as sensor

    order = []

    class Client:
        def __init__(self, **_kwargs):
            pass

        @staticmethod
        def close():
            return None

    class Spool:
        def __init__(self, *_args, **_kwargs):
            pass

    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", "s" * 40)
    monkeypatch.delenv("SENTINEL_SENSOR_ENROLLMENT_TOKEN", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(sensor.httpx, "Client", Client)
    monkeypatch.setattr(sensor, "EncryptedEventSpool", Spool)
    monkeypatch.setattr(sensor, "validate_configuration", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sensor, "tls_context", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(sensor, "default_state_path", lambda _sensor_id: tmp_path / "state.json")
    monkeypatch.setattr(
        sensor,
        "default_credential_path",
        lambda _sensor_id: pytest.fail("credential path must not be resolved when a signing key is already provided"),
    )
    monkeypatch.setattr(sensor, "heartbeat_outbox_status", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(sensor, "send_heartbeat", lambda *_args, **_kwargs: order.append("heartbeat"))
    monkeypatch.setattr(
        sensor,
        "collect_once",
        lambda *_args, **_kwargs: order.append("collect")
        or {
            "channels": {},
            "queued_events": 0,
            "queued_bytes": 0,
            "queued_batches": 0,
            "sent": 0,
            "delivery_error": None,
        },
    )
    monkeypatch.setattr(sensor, "emit_service_status", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sensor.time, "monotonic", lambda: 10.0)

    assert sensor.main(["--sensor-id", "sensor-7", "--asset-id", "asset-7", "--channel", "Security", "--once"]) == 0
    assert order[:2] == ["heartbeat", "collect"]


def test_default_state_path_uses_service_data_dir_without_user_profile(monkeypatch, tmp_path):
    import sentinel.windows_sensor as sensor

    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setenv("SENTINEL_RUNTIME_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(
        sensor.Path,
        "home",
        classmethod(lambda _cls: (_ for _ in ()).throw(RuntimeError("home directory unavailable"))),
    )
    assert sensor.default_state_path("service-sensor") == tmp_path / "windows-sensor-service-sensor.json"


def test_sensor_inventory_distinguishes_pending_online_stale_and_revoked(harness, monkeypatch):
    client, factory, _ = harness
    signin(client)
    current_time = now()
    monkeypatch.setattr("sentinel.api.m.now", lambda: current_time)
    with factory() as db:
        db.add_all(
            [
                Sensor(
                    id="pending-sensor", secret_encrypted="unused", asset_ids=["host"], enabled=True, last_seen=None
                ),
                Sensor(
                    id="online-sensor",
                    secret_encrypted="unused",
                    asset_ids=["host"],
                    enabled=True,
                    last_seen=current_time - timedelta(seconds=180),
                ),
                Sensor(
                    id="stale-sensor",
                    secret_encrypted="unused",
                    asset_ids=["host"],
                    enabled=True,
                    last_seen=current_time - timedelta(seconds=181),
                ),
                Sensor(
                    id="revoked-sensor",
                    secret_encrypted="unused",
                    asset_ids=["host"],
                    enabled=False,
                    last_seen=current_time,
                ),
            ]
        )
        db.commit()

    response = client.get("/api/sensors")
    assert response.status_code == 200
    sensors = {sensor["id"]: sensor for sensor in response.json()}
    assert {sensor_id: sensor["status"] for sensor_id, sensor in sensors.items()} == {
        "pending-sensor": "pending",
        "online-sensor": "online",
        "stale-sensor": "stale",
        "revoked-sensor": "revoked",
    }
    assert all("secret_encrypted" not in sensor for sensor in sensors.values())


def _create_pairing_sensor(client, sensor_id="pairing-sensor", kind="endpoint"):
    headers = {"X-Sentinel-Request": "1"}
    asset_id = f"{sensor_id}-host"
    asset = client.post("/api/assets", headers=headers, json={"id": asset_id, "kind": kind, "authorized": True})
    assert asset.status_code == 201, asset.text
    enrolled = client.post("/api/sensors", headers=headers, json={"id": sensor_id, "asset_ids": [asset_id]})
    assert enrolled.status_code == 201, enrolled.text
    return headers, asset_id, enrolled.json()["secret"]


def _issue_pairing_token(client, sensor_id="pairing-sensor"):
    response = client.post(f"/api/sensors/{sensor_id}/pairing-token", headers={"X-Sentinel-Request": "1"})
    assert response.status_code == 201, response.text
    return response.json()


def _redeem_pairing_token(client, token, sensor_id, asset_id, *, secure=True):
    url = "https://testserver/api/sensors/enroll" if secure else "/api/sensors/enroll"
    return client.post(
        url,
        json={"token": token, "sensor_id": sensor_id, "asset_id": asset_id},
    )


def test_pairing_token_is_hashed_scoped_single_use_and_absent_from_audit(harness):
    client, factory, _ = harness
    signin(client)
    _headers, asset_id, original_secret = _create_pairing_sensor(client)
    issued = _issue_pairing_token(client)
    token = issued["token"]

    assert issued["sensor_id"] == "pairing-sensor"
    assert issued["asset_ids"] == [asset_id]
    remaining = datetime.fromisoformat(issued["expires_at"]) - now()
    assert 19 * 60 <= remaining.total_seconds() <= 20 * 60
    with factory() as db:
        row = db.get(SensorPairingToken, digest(token))
        assert row and row.sensor_id == "pairing-sensor" and row.consumed_at is None
        assert row.token_hash != token
        audit_entries = list(db.scalars(select(Audit)))
        audit_text = json.dumps([entry.detail for entry in audit_entries], sort_keys=True)
        assert token not in audit_text
        assert original_secret not in audit_text

    insecure = _redeem_pairing_token(client, token, "pairing-sensor", asset_id, secure=False)
    assert insecure.status_code == 400
    redeemed = _redeem_pairing_token(client, token, "pairing-sensor", asset_id)
    assert redeemed.status_code == 200, redeemed.text
    assert redeemed.json() == {"sensor_id": "pairing-sensor", "asset_ids": [asset_id], "secret": original_secret}
    assert _redeem_pairing_token(client, token, "pairing-sensor", asset_id).status_code == 401


def test_network_sensor_asset_can_be_paired_to_exactly_its_authorized_scope(harness):
    client, _, _ = harness
    signin(client)
    _headers, asset_id, _secret = _create_pairing_sensor(client, "suricata-pairing", "network_sensor")
    issued = _issue_pairing_token(client, "suricata-pairing")

    assert issued["asset_ids"] == [asset_id]
    redeemed = _redeem_pairing_token(client, issued["token"], "suricata-pairing", asset_id)
    assert redeemed.status_code == 200, redeemed.text
    assert redeemed.json()["asset_ids"] == [asset_id]


def test_pairing_token_wrong_scope_does_not_consume_it_and_reissue_supersedes(harness):
    client, _, _ = harness
    signin(client)
    _headers, asset_id, _secret = _create_pairing_sensor(client)
    first = _issue_pairing_token(client)
    replacement = _issue_pairing_token(client)

    assert _redeem_pairing_token(client, first["token"], "pairing-sensor", asset_id).status_code == 401
    wrong_asset = _redeem_pairing_token(client, replacement["token"], "pairing-sensor", "another-host")
    assert wrong_asset.status_code == 422
    assert _redeem_pairing_token(client, replacement["token"], "pairing-sensor", asset_id).status_code == 200


def test_pairing_requires_one_authorized_endpoint_and_asset_deauthorization_revokes_token(harness):
    client, _, _ = harness
    signin(client)
    headers, asset_id, _secret = _create_pairing_sensor(client)
    token = _issue_pairing_token(client)

    deauthorized = client.post(
        "/api/assets",
        headers=headers,
        json={"id": asset_id, "kind": "endpoint", "authorized": False},
    )
    assert deauthorized.status_code == 201
    assert _redeem_pairing_token(client, token["token"], "pairing-sensor", asset_id).status_code == 401


def test_pairing_refuses_multi_asset_sensor_scope(harness):
    client, _, _ = harness
    signin(client)
    headers, _asset_id, _secret = _create_pairing_sensor(client)
    assert (
        client.post("/api/assets", headers=headers, json={"id": "pairing-second-host", "authorized": True}).status_code
        == 201
    )
    assert (
        client.post(
            "/api/sensors",
            headers=headers,
            json={"id": "pairing-multi-sensor", "asset_ids": ["pairing-sensor-host", "pairing-second-host"]},
        ).status_code
        == 201
    )
    response = client.post("/api/sensors/pairing-multi-sensor/pairing-token", headers=headers)
    assert response.status_code == 409


def test_pairing_token_expiry_rotation_and_revoke_fail_closed(harness):
    client, factory, _ = harness
    signin(client)
    headers, asset_id, _secret = _create_pairing_sensor(client)
    expired = _issue_pairing_token(client)
    with factory() as db:
        row = db.get(SensorPairingToken, digest(expired["token"]))
        row.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert _redeem_pairing_token(client, expired["token"], "pairing-sensor", asset_id).status_code == 401

    before_rotation = _issue_pairing_token(client)
    rotated = client.post(
        "/api/sensors/pairing-sensor/rotate-secret",
        headers=headers,
        json={"reason": "scheduled_rotation", "confirmed": True},
    )
    assert rotated.status_code == 200, rotated.text
    assert _redeem_pairing_token(client, before_rotation["token"], "pairing-sensor", asset_id).status_code == 401

    before_revoke = _issue_pairing_token(client)
    revoked = client.delete("/api/sensors/pairing-sensor", headers=headers)
    assert revoked.status_code == 200, revoked.text
    assert _redeem_pairing_token(client, before_revoke["token"], "pairing-sensor", asset_id).status_code == 401


def test_only_admin_can_issue_sensor_pairing_token(harness):
    client, _, _ = harness
    signin(client)
    _headers, _asset_id, _secret = _create_pairing_sensor(client)
    signin(client, "analyst")
    response = client.post("/api/sensors/pairing-sensor/pairing-token", headers={"X-Sentinel-Request": "1"})
    assert response.status_code == 403


def test_pairing_client_validates_response_and_hides_credentials_from_reader_environment(monkeypatch):
    token = "T" * 43
    secret = "sensor-signing-secret-with-enough-length-0123456789"

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"sensor_id": "pairing-sensor", "asset_ids": ["pairing-host"], "secret": secret}

    class Client:
        def post(self, url, *, json):
            assert url == "https://gateway.example.test/api/sensors/enroll"
            assert json == {"token": token, "sensor_id": "pairing-sensor", "asset_id": "pairing-host"}
            return Response()

    assert (
        exchange_pairing_token(Client(), "https://gateway.example.test", token, "pairing-sensor", "pairing-host")
        == secret
    )

    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", secret)
    monkeypatch.setenv("SENTINEL_SENSOR_ENROLLMENT_TOKEN", token)
    environment = reader_environment()
    assert "SENTINEL_SENSOR_SECRET" not in environment
    assert "SENTINEL_SENSOR_ENROLLMENT_TOKEN" not in environment


def test_pairing_client_rejects_malformed_token_scope_and_error_body_leaks():
    class Client:
        calls = 0

        def post(self, *_args, **_kwargs):
            self.calls += 1

            class Response:
                status_code = 401

                @staticmethod
                def json():
                    return {"secret": "should-not-be-displayed"}

            return Response()

    client = Client()
    with pytest.raises(ValueError, match="malformed"):
        exchange_pairing_token(client, "https://gateway.example.test", "bad", "pairing-sensor", "pairing-host")
    assert client.calls == 0
    with pytest.raises(RuntimeError, match="HTTP 401") as error:
        exchange_pairing_token(client, "https://gateway.example.test", "T" * 43, "pairing-sensor", "pairing-host")
    assert "should-not-be-displayed" not in str(error.value)


def test_pairing_client_rejects_server_identity_mismatch():
    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {
                "sensor_id": "other-sensor",
                "asset_ids": ["pairing-host"],
                "secret": "sensor-signing-secret-with-enough-length-0123456789",
            }

    class Client:
        @staticmethod
        def post(*_args, **_kwargs):
            return Response()

    with pytest.raises(RuntimeError, match="does not match"):
        exchange_pairing_token(Client(), "https://gateway.example.test", "T" * 43, "pairing-sensor", "pairing-host")


def test_paired_sensor_credential_is_dpapi_protected_and_bound_to_sensor(tmp_path, monkeypatch):
    import sys

    import sentinel.windows_sensor as sensor

    secret = "sensor-signing-secret-with-enough-length-0123456789"
    protected_prefix = b"dpapi-protected:"
    fake_dpapi = SimpleNamespace(
        CryptProtectData=lambda value, *_args: protected_prefix + value,
        CryptUnprotectData=lambda value, *_args: ("description", value[len(protected_prefix) :]),
    )
    monkeypatch.setattr(sensor.os, "name", "nt")
    monkeypatch.setitem(sys.modules, "win32crypt", fake_dpapi)
    path = tmp_path / "sensor.credential"

    sensor.save_sensor_credential(path, "pairing-sensor", "pairing-host", secret)

    assert secret.encode() not in path.read_bytes()
    assert sensor.load_sensor_credential(path, "pairing-sensor", "pairing-host") == secret
    with pytest.raises(RuntimeError, match="different sensor or asset"):
        sensor.load_sensor_credential(path, "other-sensor", "pairing-host")

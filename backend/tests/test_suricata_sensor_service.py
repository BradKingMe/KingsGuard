import json
import os

import httpx
import pytest
from cryptography.fernet import Fernet

from sentinel.adapters.suricata import normalize_eve_line
from sentinel.suricata_sensor_service import (
    SuricataEveFollower,
    SuricataSensorConfig,
    accumulate_source_cycle,
    heartbeat_source_status,
    load_source_window,
    merge_source_error,
    pair_sensor,
    run_service,
    save_source_window,
)
from sentinel.telemetry_spool import EncryptedEventSpool, TelemetrySpoolFull

SENSOR_ID = "home_network_sensor"
ASSET_ID = "home_network"


def alert(timestamp, signature_id):
    return json.dumps(
        {
            "timestamp": timestamp,
            "event_type": "alert",
            "src_ip": "192.168.1.40",
            "src_port": 43122,
            "dest_ip": "192.168.1.1",
            "dest_port": 443,
            "proto": "TCP",
            "flow_id": signature_id,
            "alert": {"signature_id": signature_id, "signature": f"Synthetic rule {signature_id}", "severity": 2},
            "http": {"uri": "/must-not-be-retained"},
            "payload": "must-not-be-retained",
        },
        separators=(",", ":"),
    )


def dns(timestamp, name):
    return json.dumps(
        {
            "timestamp": timestamp,
            "event_type": "dns",
            "src_ip": "192.168.1.40",
            "dest_ip": "192.168.1.1",
            "proto": "UDP",
            "dns": {"type": "query", "rrname": name, "rrtype": "A"},
        },
        separators=(",", ":"),
    )


def follower(tmp_path, eve, *, spool=None):
    key = Fernet.generate_key()
    fernet = Fernet(key)
    spool = spool or EncryptedEventSpool(
        tmp_path / "outbox", SENSOR_ID, ASSET_ID, protect=fernet.encrypt, unprotect=fernet.decrypt
    )
    return SuricataEveFollower(eve, tmp_path / "state" / "cursor.json", SENSOR_ID, ASSET_ID, spool), spool


def test_suricata_source_heartbeat_contains_only_bounded_cycle_health():
    cycle = {
        "records": 12,
        "events": 3,
        "unsupported": 8,
        "rejected": 1,
        "rotation_gap": True,
        "secret": "must-not-leave-the-host",
    }
    assert heartbeat_source_status(cycle) == {
        "source_kind": "suricata_eve",
        "source_status": "degraded",
        "source_records": 12,
        "source_events": 3,
        "source_unsupported": 8,
        "source_rejected": 1,
        "source_rotation_gap": True,
        "source_error": "rotation_gap",
    }
    assert (
        heartbeat_source_status({"records": 0, "events": 0, "unsupported": 0, "rejected": 0})["source_status"]
        == "healthy"
    )
    assert heartbeat_source_status(None, FileNotFoundError())["source_error"] == "source_unavailable"
    assert heartbeat_source_status(None, RuntimeError())["source_error"] == "cursor_error"
    assert heartbeat_source_status(None, delivery_error=OSError())["source_error"] == "outbox_error"


def test_suricata_health_aggregates_across_poll_cycles_and_retains_errors_until_ack():
    window = {"records": 0, "events": 0, "unsupported": 0, "rejected": 0, "rotation_gap": False}
    accumulate_source_cycle(window, {"records": 3, "events": 2, "unsupported": 1, "rejected": 0})
    accumulate_source_cycle(window, {"records": 4, "events": 1, "unsupported": 2, "rejected": 1})
    window["rotation_gap"] = True
    error = merge_source_error(None, "records_rejected")
    error = merge_source_error(error, "rotation_gap")
    assert error == "rotation_gap"
    report = heartbeat_source_status(window, error)
    assert report["source_records"] == 7
    assert report["source_events"] == 3
    assert report["source_unsupported"] == 3
    assert report["source_rejected"] == 1
    assert report["source_rotation_gap"] is True
    assert report["source_error"] == "rotation_gap"
    assert (
        heartbeat_source_status({"records": 0, "events": 0, "unsupported": 0, "rejected": 0})["source_status"]
        == "healthy"
    )


def test_suricata_health_window_survives_restart_and_rejects_corrupt_state(tmp_path):
    path = tmp_path / "source-health-window.json"
    window = {"records": 17, "events": 6, "unsupported": 9, "rejected": 2, "rotation_gap": True}
    save_source_window(path, window, "rotation_gap")
    restored, error = load_source_window(path)
    assert restored == window
    assert error == "rotation_gap"
    path.write_text('{"version":1,"unexpected":"field"}', encoding="utf-8")
    restored, error = load_source_window(path)
    assert restored == {"records": 0, "events": 0, "unsupported": 0, "rejected": 0, "rotation_gap": False}
    assert error == "source_state_error"


def test_initial_baseline_skips_history_then_queues_only_new_allowlisted_events(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text(alert("2026-12-15T11:00:00Z", 10) + "\n", encoding="utf-8")
    source, spool = follower(tmp_path, eve)

    baseline = source.cycle()
    assert baseline["baseline"] is True
    assert spool.stats()["events"] == 0

    eve.write_text(
        eve.read_text(encoding="utf-8")
        + alert("2026-12-15T11:00:01Z", 11)
        + "\n"
        + json.dumps({"event_type": "http", "http": {"uri": "/skip"}})
        + "\n"
        + dns("2026-12-15T11:00:02Z", "example.test")
        + "\n",
        encoding="utf-8",
    )
    result = source.cycle()

    assert result["records"] == 3
    assert result["events"] == 2
    assert result["unsupported"] == 1
    batches = sorted((tmp_path / "outbox").glob("*.kgspool"))
    assert len(batches) == 1
    ciphertext = batches[0].read_bytes()
    assert b"must-not-be-retained" not in ciphertext
    events = source.spool._decode(batches[0], 2)
    assert {event["event_type"] for event in events} == {"network_alert", "dns_query"}
    assert all(event["host"] == ASSET_ID for event in events)
    assert all("payload" not in event and "uri" not in event for event in events)


def test_initial_baseline_skips_a_preexisting_oversized_unterminated_tail(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_bytes((alert("2026-12-15T10:59:00Z", 9) + "\n" + "x" * 80_000).encode())
    source, spool = follower(tmp_path, eve)

    baseline = source.cycle()

    assert baseline["baseline"] is True
    state = json.loads(source.state_path.read_text(encoding="utf-8"))
    assert state["offset"] == eve.stat().st_size
    assert state["discarding_line"] is True
    with eve.open("ab") as stream:
        stream.write(b"\n" + alert("2026-12-15T11:00:01Z", 13).encode() + b"\n")
    result = source.cycle()
    assert result["events"] == 1
    assert result["rejected"] == 1
    assert spool.stats()["events"] == 1


def test_partial_record_waits_for_newline_and_invalid_utf8_is_counted(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_bytes(b"")
    source, spool = follower(tmp_path, eve)
    source.cycle()
    partial = alert("2026-12-15T11:00:01Z", 12)
    with eve.open("ab") as stream:
        stream.write(partial.encode())
    result = source.cycle()
    assert result["partial"] is True
    assert result["events"] == 0
    assert spool.stats()["events"] == 0

    with eve.open("ab") as stream:
        stream.write(b"\n\xff\n")
    result = source.cycle()
    assert result["events"] == 1
    assert result["rejected"] == 1
    assert spool.stats()["events"] == 1


def test_rotation_drains_prior_inode_before_new_active_file(tmp_path, monkeypatch):
    import sentinel.suricata_sensor_service as service

    monkeypatch.setattr(service, "MAX_LINES_PER_CYCLE", 1)
    eve = tmp_path / "eve.json"
    eve.write_text("", encoding="utf-8")
    source, spool = follower(tmp_path, eve)
    source.cycle()
    with eve.open("a", encoding="utf-8") as stream:
        stream.write(alert("2026-12-15T11:01:01Z", 21) + "\n")
        stream.write(alert("2026-12-15T11:01:02Z", 22) + "\n")
        stream.write(alert("2026-12-15T11:01:02Z", 23) + "\n")
    first = source.cycle()
    assert first["events"] == 1

    rotated = tmp_path / "eve.json.1"
    os.replace(eve, rotated)
    eve.write_text(dns("2026-12-15T11:01:03Z", "rotated.test") + "\n", encoding="utf-8")
    draining = source.cycle()
    assert draining["draining_rotation"] is True
    assert draining["events"] == 1
    finished = source.cycle()
    assert finished["draining_rotation"] is False
    assert finished["events"] == 2
    assert spool.stats()["events"] == 4


def test_queue_full_does_not_advance_source_cursor(tmp_path):
    eve = tmp_path / "eve.json"
    eve.write_text("", encoding="utf-8")

    class FullSpool:
        def enqueue(self, _events):
            raise TelemetrySpoolFull("full")

    source, _spool = follower(tmp_path, eve, spool=FullSpool())
    source.cycle()
    original_state = source.state_path.read_bytes()
    with eve.open("a", encoding="utf-8") as stream:
        stream.write(alert("2026-12-15T11:02:01Z", 31) + "\n")
    with pytest.raises(TelemetrySpoolFull):
        source.cycle()
    assert source.state_path.read_bytes() == original_state

    recovered, spool = follower(tmp_path, eve)
    result = recovered.cycle()
    assert result["events"] == 1
    assert spool.stats()["events"] == 1


def test_oversize_untrusted_record_is_discarded_incrementally_and_following_event_survives(tmp_path, monkeypatch):
    import sentinel.suricata_sensor_service as service

    monkeypatch.setattr(service, "MAX_READ_BYTES_PER_CYCLE", 70 * 1024)
    eve = tmp_path / "eve.json"
    eve.write_bytes(b"")
    source, spool = follower(tmp_path, eve)
    source.cycle()
    with eve.open("ab") as stream:
        stream.write(b"x" * 200_000 + b"\n")
        stream.write(alert("2026-12-15T11:02:30Z", 32).encode() + b"\n")

    first = source.cycle()
    assert first["events"] == 0
    assert json.loads(source.state_path.read_text(encoding="utf-8"))["discarding_line"] is True
    source.cycle()
    last = source.cycle()
    assert last["events"] == 1
    assert last["rejected"] == 1
    assert spool.stats()["events"] == 1


def test_event_ids_and_evidence_minimization_are_stable_for_replayed_lines():
    line = alert("2026-12-15T11:03:01Z", 41)
    first = normalize_eve_line(line, sensor_id=SENSOR_ID, asset_id=ASSET_ID)
    replay = normalize_eve_line(line, sensor_id=SENSOR_ID, asset_id=ASSET_ID)
    assert first["id"] == replay["id"]
    assert "payload" not in first
    assert "http" not in first


def test_config_rejects_wide_cleartext_transport_and_nonabsolute_eve_path():
    values = {
        "version": 1,
        "api_url": "https://hub.example.test",
        "sensor_id": SENSOR_ID,
        "asset_id": ASSET_ID,
        "eve_path": "/var/log/suricata/eve.json",
        "encrypted_secret": "A" * 100,
    }
    SuricataSensorConfig.model_validate(values)
    for changes in (
        {"api_url": "http://hub.example.test"},
        {"api_url": "http://192.168.1.2:8000"},
        {"eve_path": "eve.json"},
        {"sensor_id": "../host"},
    ):
        with pytest.raises(ValueError):
            SuricataSensorConfig.model_validate({**values, **changes})


def test_pairing_uses_verified_https_and_stores_only_encrypted_secret(tmp_path, monkeypatch, capsys):
    secret = "suricata-sensor-secret-for-tests-0123456789"
    calls = []

    class Response:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"sensor_id": SENSOR_ID, "asset_ids": [ASSET_ID], "secret": secret}

    class Client:
        def __init__(self, **kwargs):
            calls.append(("client", kwargs))

        def post(self, url, *, json):
            calls.append(("post", url, json))
            return Response()

        def close(self):
            calls.append(("close",))

    monkeypatch.setattr("sentinel.suricata_sensor_service.httpx.Client", Client)
    eve = tmp_path / "eve.json"
    eve.write_text("", encoding="utf-8")
    config_path = tmp_path / "etc" / "sensor.json"
    key_path = tmp_path / "etc" / "sensor.key"
    config = pair_sensor(
        api_url="https://hub.example.test:8443",
        sensor_id=SENSOR_ID,
        asset_id=ASSET_ID,
        eve_path=str(eve),
        token="p" * 43,
        config_path=config_path,
        key_path=key_path,
    )

    assert calls[0][1]["follow_redirects"] is False
    assert calls[0][1]["trust_env"] is False
    assert calls[1] == (
        "post",
        "https://hub.example.test:8443/api/sensors/enroll",
        {"token": "p" * 43, "sensor_id": SENSOR_ID, "asset_id": ASSET_ID},
    )
    assert secret not in config_path.read_text(encoding="utf-8")
    assert secret not in capsys.readouterr().out
    fernet = Fernet(key_path.read_bytes().strip())
    assert fernet.decrypt(config.encrypted_secret.encode()).decode() == secret
    if os.name != "nt":
        assert key_path.stat().st_mode & 0o777 == 0o640
        assert config_path.stat().st_mode & 0o777 == 0o640


def test_service_retains_encrypted_outbox_through_hub_outage_then_retries(tmp_path, monkeypatch):
    import sentinel.suricata_sensor_service as service

    monkeypatch.setattr(service.sys, "platform", "linux")
    eve = tmp_path / "eve.json"
    eve.write_bytes(b"")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    key = Fernet.generate_key()
    fernet = Fernet(key)
    secret = "suricata-sensor-secret-for-outage-test-123456"
    config_path = tmp_path / "control" / "sensor.json"
    key_path = tmp_path / "control" / "sensor.key"
    config_path.parent.mkdir()
    key_path.write_bytes(key + b"\n")
    config = SuricataSensorConfig(
        version=1,
        api_url="https://hub.example.test",
        sensor_id=SENSOR_ID,
        asset_id=ASSET_ID,
        eve_path=str(eve),
        encrypted_secret=fernet.encrypt(secret.encode()).decode(),
    )
    config_path.write_text(config.model_dump_json(), encoding="utf-8")
    spool = EncryptedEventSpool(
        state_dir / "outbox", SENSOR_ID, ASSET_ID, protect=fernet.encrypt, unprotect=fernet.decrypt
    )
    source = SuricataEveFollower(eve, state_dir / "eve-cursor.json", SENSOR_ID, ASSET_ID, spool)
    source.cycle()
    with eve.open("a", encoding="utf-8") as stream:
        stream.write(alert("2026-12-15T11:04:01Z", 51) + "\n")

    class DownClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, *_args, **_kwargs):
            raise httpx.ConnectError("offline")

        def close(self):
            pass

    monkeypatch.setattr(service.httpx, "Client", DownClient)
    reported_heartbeats = []
    monkeypatch.setattr(
        service,
        "send_heartbeat",
        lambda _client, _api, _sensor, _secret, outbox=None: reported_heartbeats.append(outbox),
    )
    assert run_service(config_path, key_path, state_dir, once=True) == 0
    assert reported_heartbeats[0]["source_kind"] == "suricata_eve"
    assert reported_heartbeats[0]["source_status"] == "degraded"
    assert reported_heartbeats[0]["source_error"] == "outbox_error"
    assert reported_heartbeats[0]["source_records"] == 1
    assert spool.stats()["events"] == 1
    encrypted_batch = next((state_dir / "outbox").glob("*.kgspool"))
    assert b"Synthetic rule 51" not in encrypted_batch.read_bytes()
    status = json.loads((state_dir / "sensor-status.json").read_text(encoding="utf-8"))
    assert status["delivery_error"] == "ConnectError"
    assert status["outbox"]["events"] == 1

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"status": "queued", "accepted": 1, "duplicates": 0}

    class OnlineClient:
        def __init__(self, **_kwargs):
            self.requests = []

        def post(self, url, **kwargs):
            self.requests.append((url, kwargs))
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(service.httpx, "Client", OnlineClient)
    assert run_service(config_path, key_path, state_dir, once=True) == 0
    assert spool.stats()["events"] == 0

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import UUID

import pytest
from conftest import signin
from sqlalchemy import select

from sentinel.adapters.suricata import MAX_EVE_LINE_BYTES, normalize_eve_line
from sentinel.models import Alert, Event
from sentinel.rules import direct_matches
from sentinel.schemas import NormalizedEvent
from sentinel.windows_sensor import sensor_headers
from sentinel.worker import process_batch


def eve_record(event_type, **values):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "flow_id": 18446744073709551610,
        "in_iface": "eth1",
        "event_type": event_type,
        "src_ip": "192.168.1.25",
        "src_port": 51234,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        **values,
    }


def encode(record):
    return json.dumps(record, separators=(",", ":"))


def test_alert_maps_only_reviewed_metadata_and_has_stable_id():
    record = eve_record(
        "alert",
        alert={
            "action": "allowed",
            "signature_id": 2025001,
            "signature": "ET SCAN observed test signature",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
        payload="must not be forwarded",
        http={"uri": "/private/path"},
    )
    line = encode(record)

    event = normalize_eve_line(line, sensor_id="home-net-01", asset_id="network-sensor-01")

    assert event["event_type"] == "network_alert"
    assert event["source"] == "network"
    assert event["host"] == "network-sensor-01"
    assert event["signature_id"] == 2025001
    assert event["signature_category"] == "Attempted Information Leak"
    assert event["network_severity"] == 2
    assert event["flow_id"] == "18446744073709551610"
    assert "payload" not in event and "http" not in event and "in_iface" not in event
    assert event["id"] == normalize_eve_line(line, sensor_id="home-net-01", asset_id="network-sensor-01")["id"]
    assert UUID(event["id"])
    NormalizedEvent.model_validate(event)


def test_dns_query_and_tls_server_name_are_normalized_and_responses_are_skipped():
    dns = eve_record("dns", dns={"type": "query", "rrname": "Example.COM.", "rrtype": "A", "answers": []})
    tls = eve_record("tls", tls={"sni": "Portal.Example.COM.", "version": "TLS 1.3", "ja3": "sensitive-extra"})
    answer = eve_record("dns", dns={"type": "answer", "rrname": "example.com", "answers": ["198.51.100.9"]})

    dns_event = normalize_eve_line(encode(dns), sensor_id="home-net-01", asset_id="network-sensor-01")
    tls_event = normalize_eve_line(encode(tls), sensor_id="home-net-01", asset_id="network-sensor-01")

    assert dns_event["event_type"] == "dns_query" and dns_event["domain"] == "example.com"
    assert dns_event["operation"] == "dns_query"
    assert tls_event["event_type"] == "network_connection" and tls_event["domain"] == "portal.example.com"
    assert tls_event["operation"] == "tls_client_hello"
    assert "ja3" not in tls_event and "answers" not in dns_event
    assert normalize_eve_line(encode(answer), sensor_id="home-net-01", asset_id="network-sensor-01") is None


@pytest.mark.parametrize(
    "record",
    [
        {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "http", "http": {"uri": "/x"}},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "flow", "flow": {"bytes_toserver": 3}},
        {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "fileinfo", "fileinfo": {"filename": "x"}},
    ],
)
def test_unapproved_eve_event_types_are_skipped(record):
    assert normalize_eve_line(encode(record), sensor_id="home-net-01", asset_id="network-sensor-01") is None


def test_malformed_and_oversized_eve_records_fail_closed():
    with pytest.raises(ValueError, match="valid JSON"):
        normalize_eve_line("not json", sensor_id="home-net-01", asset_id="network-sensor-01")
    with pytest.raises(ValueError, match="64 KiB"):
        normalize_eve_line(" " * (MAX_EVE_LINE_BYTES + 1), sensor_id="home-net-01", asset_id="network-sensor-01")
    with pytest.raises(ValueError, match="destination address"):
        normalize_eve_line(
            encode(eve_record("dns", dest_ip="not-an-address", dns={"type": "query", "rrname": "example.com"})),
            sensor_id="home-net-01",
            asset_id="network-sensor-01",
        )
    with pytest.raises(ValueError, match="signature ID"):
        normalize_eve_line(
            encode(eve_record("alert", alert={"signature_id": 0, "signature": "bad"})),
            sensor_id="home-net-01",
            asset_id="network-sensor-01",
        )
    with pytest.raises(ValueError, match="event type"):
        normalize_eve_line(
            encode({"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": []}),
            sensor_id="home-net-01",
            asset_id="network-sensor-01",
        )
    deeply_nested = '{"event_type":"alert","nested":' + ("[" * 10000) + "0" + ("]" * 10000) + "}"
    with pytest.raises(ValueError, match="valid JSON"):
        normalize_eve_line(deeply_nested, sensor_id="home-net-01", asset_id="network-sensor-01")


def test_network_alert_rule_severity_uses_sensor_priority_without_attack_attribution():
    high = SimpleNamespace(event_type="network_alert", payload={"network_severity": 1})
    medium = SimpleNamespace(event_type="network_alert", payload={"network_severity": 3})

    assert direct_matches(high) == ["network_sensor_high_alert"]
    assert direct_matches(medium) == ["network_sensor_alert"]


def test_suricata_event_ingests_through_signed_api_and_creates_cited_alert(harness):
    client, factory, _cfg = harness
    signin(client)
    assert client.post(
        "/api/assets",
        headers={"X-Sentinel-Request": "1"},
        json={"id": "network-sensor-01", "kind": "server", "authorized": True},
    ).status_code == 201
    enrollment = client.post(
        "/api/sensors",
        headers={"X-Sentinel-Request": "1"},
        json={"id": "home-net-01", "asset_ids": ["network-sensor-01"]},
    )
    assert enrollment.status_code == 201, enrollment.text
    secret = enrollment.json()["secret"]

    record = eve_record(
        "alert",
        alert={"signature_id": 2025001, "signature": "ET SCAN observed test signature", "severity": 1},
    )
    event = normalize_eve_line(encode(record), sensor_id="home-net-01", asset_id="network-sensor-01")
    body = json.dumps({"events": [event]}, separators=(",", ":")).encode()
    response = client.post(
        "/api/events",
        content=body,
        headers=sensor_headers("home-net-01", secret, body),
    )
    assert response.status_code == 202, response.text
    assert response.json() == {"accepted": 1, "duplicates": 0, "status": "queued"}
    duplicate = client.post(
        "/api/events",
        content=body,
        headers=sensor_headers("home-net-01", secret, body),
    )
    assert duplicate.status_code == 202
    assert duplicate.json() == {"accepted": 0, "duplicates": 1, "status": "queued"}

    with factory() as db:
        assert process_batch(db) == 1
    with factory() as db:
        stored = db.scalar(select(Event).where(Event.sensor_id == "home-net-01"))
        alert = db.scalar(select(Alert).where(Alert.rule_id == "network_sensor_high_alert"))
        assert stored is not None and stored.payload["signature_id"] == 2025001
        assert alert is not None and stored.id in alert.evidence_ids

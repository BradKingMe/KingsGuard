from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import select

from sentinel import detection
from sentinel.models import Alert, Asset, Event, now


def add_events(db, specs):
    events = []
    hosts = {spec.get("host", "correlation-host") for spec in specs}
    db.add_all(Asset(id=host, authorized=True) for host in hosts)
    for spec in specs:
        events.append(
            Event(
                id=str(uuid4()),
                sensor_id="correlation-test-sensor",
                timestamp=spec["timestamp"],
                source=spec.get("source", "identity"),
                event_type=spec["event_type"],
                host=spec.get("host", "correlation-host"),
                user=spec.get("user"),
                src_ip=spec.get("src_ip", "198.51.100.24"),
                dst_ip=spec.get("dst_ip"),
                payload=spec.get("payload", {}),
                simulation=False,
            )
        )
    db.add_all(events)
    db.flush()
    return events


def get_alert(db, rule_id):
    return db.scalar(select(Alert).where(Alert.rule_id == rule_id))


def test_password_spray_correlation_keeps_all_evidence_for_late_event(harness):
    _, factory, _ = harness
    base = now()
    specs = [
        {
            "timestamp": base + timedelta(seconds=index),
            "event_type": "auth_failure",
            "user": f"user-{index}" if index < 5 else "user-0",
        }
        for index in range(6)
    ]
    with factory() as db:
        events = add_events(db, specs)

        # Process the earliest event after the full batch is present to cover late arrival.
        detection.process_event(db, events[0])

        alert = get_alert(db, "password_spray")
        assert alert is not None
        assert set(alert.evidence_ids) == {event.id for event in events}
        failure_alert = get_alert(db, "auth_failures")
        assert failure_alert is not None
        assert set(failure_alert.evidence_ids) == {event.id for event in events}


def test_success_after_failures_requires_strictly_earlier_failures(harness):
    _, factory, _ = harness
    from sentinel.models import RuleConfig

    timestamp = now()
    with factory() as db:
        db.add(RuleConfig(id="success_after_failures", threshold=1, enabled=True, version=1))
        failure, success = add_events(
            db,
            [
                {"timestamp": timestamp, "event_type": "auth_failure", "user": "same-time-user"},
                {"timestamp": timestamp, "event_type": "auth_success", "user": "same-time-user"},
            ],
        )

        detection.process_event(db, success)

        assert get_alert(db, "success_after_failures") is None
        assert failure.id != success.id


def test_lateral_movement_and_exploit_burst_keep_qualifying_evidence(harness):
    _, factory, _ = harness
    base = now()
    for rule_id, event_type, specs in (
        (
            "lateral_movement",
            "auth_success",
            [
                {"timestamp": base + timedelta(seconds=index), "event_type": "auth_success", "host": f"node-{index}"}
                for index in range(3)
            ],
        ),
        (
            "exploit_burst",
            "exploitation_attempt",
            [
                {"timestamp": base + timedelta(seconds=index), "event_type": "exploitation_attempt"}
                for index in range(5)
            ],
        ),
    ):
        with factory() as db:
            events = add_events(db, specs)
            detection.process_event(db, events[0])

            alert = get_alert(db, rule_id)
            assert alert is not None, event_type
            assert set(alert.evidence_ids) == {event.id for event in events}


def test_cross_host_chain_requires_order_and_progress_on_three_hosts(harness):
    _, factory, _ = harness
    base = now()
    specs = [
        {"timestamp": base, "event_type": "exploitation_attempt", "host": "entry-host"},
        {"timestamp": base + timedelta(seconds=1), "event_type": "auth_success", "host": "entry-host"},
        {"timestamp": base + timedelta(seconds=2), "event_type": "remote_exec", "host": "app-host-01"},
        {"timestamp": base + timedelta(seconds=3), "event_type": "remote_exec", "host": "app-host-02"},
    ]
    with factory() as db:
        events = add_events(db, specs)

        detection.process_event(db, events[-1])

        alert = get_alert(db, "coordinated_host_chain")
        assert alert is not None
        assert set(alert.evidence_ids) == {event.id for event in events}


@pytest.mark.parametrize("case", ["no_attack_start", "two_progress_hosts", "outside_window", "prior_progress"])
def test_cross_host_chain_rejects_incomplete_or_slow_sequences(harness, case):
    _, factory, _ = harness
    base = now()
    if case == "no_attack_start":
        specs = [
            {"timestamp": base + timedelta(seconds=index), "event_type": kind, "host": host}
            for index, (kind, host) in enumerate(
                [("auth_success", "entry-host"), ("remote_exec", "app-host-01"), ("remote_exec", "app-host-02")]
            )
        ]
    elif case == "two_progress_hosts":
        specs = [
            {"timestamp": base, "event_type": "exploitation_attempt", "host": "entry-host"},
            {"timestamp": base + timedelta(seconds=1), "event_type": "auth_success", "host": "entry-host"},
            {"timestamp": base + timedelta(seconds=2), "event_type": "remote_exec", "host": "app-host-01"},
        ]
    elif case == "outside_window":
        specs = [
            {"timestamp": base, "event_type": "exploitation_attempt", "host": "entry-host"},
            {"timestamp": base + timedelta(seconds=20), "event_type": "auth_success", "host": "entry-host"},
            {"timestamp": base + timedelta(seconds=80), "event_type": "remote_exec", "host": "app-host-01"},
            {"timestamp": base + timedelta(seconds=121), "event_type": "remote_exec", "host": "app-host-02"},
        ]
    else:
        specs = [
            {"timestamp": base, "event_type": "auth_success", "host": "entry-host"},
            {"timestamp": base + timedelta(seconds=1), "event_type": "remote_exec", "host": "app-host-01"},
            {"timestamp": base + timedelta(seconds=2), "event_type": "exploitation_attempt", "host": "app-host-02"},
            {"timestamp": base + timedelta(seconds=3), "event_type": "auth_success", "host": "app-host-02"},
        ]

    with factory() as db:
        events = add_events(db, specs)

        detection.process_event(db, events[-1])

        assert get_alert(db, "coordinated_host_chain") is None


@pytest.mark.parametrize("case", ["different_accounts", "only_two_hosts"])
def test_account_lateral_movement_has_identity_and_host_thresholds(harness, case):
    _, factory, _ = harness
    base = now()
    if case == "different_accounts":
        specs = [
            {
                "timestamp": base + timedelta(seconds=index),
                "event_type": "auth_success",
                "host": f"node-{index}",
                "user": f"admin-{index}",
                "src_ip": f"198.51.100.{index + 1}",
            }
            for index in range(3)
        ]
    else:
        specs = [
            {
                "timestamp": base + timedelta(seconds=index),
                "event_type": "auth_success",
                "host": f"node-{index}",
                "user": "shared-admin",
                "src_ip": f"198.51.100.{index + 1}",
            }
            for index in range(2)
        ]

    with factory() as db:
        events = add_events(db, specs)
        detection.process_event(db, events[-1])

        assert get_alert(db, "account_lateral_movement") is None


@pytest.mark.parametrize("operation", ["udp_datagram", "icmp_echo"])
def test_recon_burst_detects_udp_port_scans_and_icmp_host_sweeps(harness, operation):
    _, factory, _ = harness
    base = now()
    if operation == "udp_datagram":
        specs = [
            {
                "timestamp": base + timedelta(seconds=index),
                "source": "network",
                "event_type": "network_connection",
                "dst_ip": "203.0.113.90",
                "payload": {"operation": operation, "dst_port": 32000 + index},
            }
            for index in range(12)
        ]
    else:
        specs = [
            {
                "timestamp": base + timedelta(seconds=index),
                "source": "network",
                "event_type": "network_connection",
                "dst_ip": f"203.0.113.{100 + index}",
                "payload": {"operation": operation},
            }
            for index in range(12)
        ]
    with factory() as db:
        events = add_events(db, specs)

        detection.process_event(db, events[-1])

        alert = get_alert(db, "recon_burst")
        assert alert is not None
        assert set(alert.evidence_ids) == {event.id for event in events}


def test_correlation_normalizes_each_related_timestamp_once(harness, monkeypatch):
    _, factory, _ = harness
    base = now()
    specs = [
        {
            "timestamp": base + timedelta(milliseconds=index),
            "source": "network",
            "event_type": "network_connection",
            "payload": {"operation": "tcp_syn", "dst_port": 65000},
            "dst_ip": "203.0.113.77",
        }
        for index in range(400)
    ]
    with factory() as db:
        events = add_events(db, specs)
        original_aware = detection.aware
        calls = 0

        def counted_aware(value):
            nonlocal calls
            calls += 1
            return original_aware(value)

        monkeypatch.setattr(detection, "aware", counted_aware)
        detection.process_event(db, events[-1])

        assert calls <= len(events) + 5
        assert get_alert(db, "recon_burst") is None

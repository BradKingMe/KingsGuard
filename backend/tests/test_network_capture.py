import ctypes
import json
import os
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
from conftest import signin
from sqlalchemy import select

from sentinel import api, network_capture, network_sensor
from sentinel.detection import automation_score, process_event
from sentinel.models import Asset, Audit, Event, Indicator, Sensor, now
from sentinel.network_capture import NetworkCaptureManager, NetworkRun, child_process_environment
from sentinel.network_sensor import (
    FlowCoalescer,
    _batch_failure_label,
    _capture_metrics,
    _driver_missed_packets,
    _drop_diagnostic,
)
from sentinel.packet_decoder import MAX_PACKET_BYTES, decode_packet
from sentinel.pktmon_capture import (
    CALLBACK_SAMPLE_INTERVAL,
    HighWaterQueue,
    PacketMonitorDataSourceList,
    PacketMonitorSession,
    PacketMonitorUnavailable,
    RealtimeStreamConfiguration,
    StreamDataDescriptor,
    StreamMetadata,
)
from sentinel.schemas import Batch
from sentinel.windows_sensor import sensor_headers
from sentinel.worker import process_batch

SECRET = "network-capture-test-secret-that-is-long-enough"


def ethernet(payload, ether_type=0x0800):
    return bytes.fromhex("66778899aabb001122334455") + struct.pack("!H", ether_type) + payload


def ipv4(payload, protocol, source="198.51.100.77", destination="192.0.2.20"):
    import ipaddress

    source_bytes = ipaddress.IPv4Address(source).packed
    destination_bytes = ipaddress.IPv4Address(destination).packed
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, protocol, 0, source_bytes, destination_bytes
    )
    return header + payload


def tcp_frame(*, port=443, payload=b"", packet_type=1, group_id=17, flags=0x02):
    header = struct.pack("!HHIIHHHH", 49152, port, 0, 0, (5 << 12) | flags, 64240, 0, 0)
    raw = ipv4(header + payload, 6)
    if packet_type == 1:
        raw = ethernet(raw)
    return SimpleNamespace(
        data=raw[:MAX_PACKET_BYTES],
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=len(raw),
        packet_type=packet_type,
        packet_group_id=group_id,
    )


def dns_frame(domain="example.org"):
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\0\0\x01\0\x01"
    dns = struct.pack("!HHHHHH", 12, 0x0100, 1, 0, 0, 0) + question
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0) + dns
    raw = ethernet(ipv4(udp, 17))
    return SimpleNamespace(
        data=raw,
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=len(raw),
        packet_type=1,
        packet_group_id=18,
    )


def tls_client_hello(server_name):
    name = server_name.encode("ascii")
    name_entry = b"\x00" + struct.pack("!H", len(name)) + name
    server_names = struct.pack("!H", len(name_entry)) + name_entry
    extension = b"\x00\x00" + struct.pack("!H", len(server_names)) + server_names
    extensions = struct.pack("!H", len(extension)) + extension
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def test_packet_decoder_emits_bounded_syn_dns_and_tls_metadata():
    syn = decode_packet(tcp_frame(), "sensor-host")
    assert len(syn) == 1
    assert syn[0]["event_type"] == "network_connection"
    assert syn[0]["source"] == "network"
    assert syn[0]["src_ip"] == "198.51.100.77"
    assert syn[0]["dst_port"] == 443
    assert syn[0]["operation"] == "tcp_syn"
    assert syn[0]["bytes_observed"] == 54
    assert not {"payload", "packet", "data"}.intersection(syn[0])

    dns = decode_packet(dns_frame("ExAmPlE.org"), "sensor-host")
    assert len(dns) == 1 and dns[0]["event_type"] == "dns_query"
    assert dns[0]["domain"] == "example.org"

    tls = decode_packet(tcp_frame(payload=tls_client_hello("updates.example.org"), flags=0x18), "sensor-host")
    assert len(tls) == 1
    assert tls[0]["operation"] == "tls_client_hello"
    assert tls[0]["domain"] == "updates.example.org"

    malformed = SimpleNamespace(
        data=b"\x45\x00\x00",
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=3,
        packet_type=3,
        packet_group_id=0,
    )
    assert decode_packet(malformed, "sensor-host") == []


def test_packet_decoder_supports_ip_layer_and_rejects_invalid_domain_and_stale_time():
    frame = tcp_frame(packet_type=3)
    events = decode_packet(frame, "sensor-host")
    assert events[0]["operation"] == "tcp_syn"
    stale = SimpleNamespace(
        data=frame.data,
        timestamp_unix=(datetime.now(timezone.utc) - timedelta(days=31)).timestamp(),
        packet_length=frame.packet_length,
        packet_type=3,
        packet_group_id=0,
    )
    assert decode_packet(stale, "sensor-host") == []
    invalid = dns_frame("not a domain!")
    assert decode_packet(invalid, "sensor-host") == []


def test_packet_decoder_covers_ipv6_icmp_and_arp_reply_metadata():
    import ipaddress

    tcp = struct.pack("!HHIIHHHH", 49152, 443, 0, 0, (5 << 12) | 0x02, 64240, 0, 0)
    ip6 = (
        struct.pack(
            "!IHBB16s16s",
            0x60000000,
            len(tcp),
            6,
            64,
            ipaddress.IPv6Address("2001:db8::1").packed,
            ipaddress.IPv6Address("2001:db8::2").packed,
        )
        + tcp
    )
    ipv6_frame = SimpleNamespace(
        data=ip6,
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=len(ip6),
        packet_type=3,
        packet_group_id=0,
    )
    assert decode_packet(ipv6_frame, "sensor-host")[0]["dst_ip"] == "2001:db8::2"

    icmp = bytes([8, 0, 0, 0, 0, 1, 0, 1])
    icmp_raw = ethernet(ipv4(icmp, 1))
    icmp_frame = SimpleNamespace(
        data=icmp_raw,
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=len(icmp_raw),
        packet_type=1,
        packet_group_id=0,
    )
    assert decode_packet(icmp_frame, "sensor-host")[0]["operation"] == "icmp_echo"

    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
    arp += bytes.fromhex("001122334455") + bytes([192, 0, 2, 15])
    arp += bytes.fromhex("66778899aabb") + bytes([192, 0, 2, 1])
    arp_raw = ethernet(arp, 0x0806)
    arp_frame = SimpleNamespace(
        data=arp_raw,
        timestamp_unix=datetime.now(timezone.utc).timestamp(),
        packet_length=len(arp_raw),
        packet_type=1,
        packet_group_id=0,
    )
    arp_event = decode_packet(arp_frame, "sensor-host")[0]
    assert arp_event["operation"] == "arp_reply" and arp_event["mac_address"] == "00:11:22:33:44:55"


def test_pktmon_callback_copies_at_most_512_bytes_into_a_bounded_queue():
    session = PacketMonitorSession(queue_size=1)
    assert session._configuration.buffer_size_multiplier == 10
    captured = bytes(range(256)) * 2
    data_size = len(captured) + ctypes.sizeof(StreamMetadata)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(buffer, captured, len(captured))
    metadata = StreamMetadata()
    metadata.packet_group_id = 123
    metadata.timestamp_100ns = int((datetime.now(timezone.utc).timestamp() + 11644473600) * 10_000_000)
    ctypes.memmove(ctypes.addressof(buffer) + len(captured), ctypes.byref(metadata), ctypes.sizeof(metadata))
    descriptor = StreamDataDescriptor(ctypes.addressof(buffer), data_size, len(captured), 0, 900, 0, 0)
    session._on_data(None, ctypes.pointer(descriptor))
    session._on_data(None, ctypes.pointer(descriptor))
    frame = session.read(timeout=0)
    assert len(frame.data) == 512 and frame.packet_length == 900
    assert frame.data == captured
    assert session.missed == 1
    assert session.drop_reasons["queue_full"] == 1
    assert "bounded reader queue overflowed" in session.error


def test_pktmon_callback_counts_frames_after_overflow_and_stops_accepting_them():
    session = PacketMonitorSession(queue_size=1)
    packet = b"bounded synthetic packet prefix"
    metadata = StreamMetadata()
    data_size = ctypes.sizeof(StreamMetadata) + len(packet)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(buffer, ctypes.byref(metadata), ctypes.sizeof(metadata))
    ctypes.memmove(ctypes.addressof(buffer) + ctypes.sizeof(metadata), packet, len(packet))
    descriptor = StreamDataDescriptor(
        ctypes.addressof(buffer), data_size, 0, ctypes.sizeof(metadata), len(packet), 0, 0
    )

    for _ in range(3):
        session._on_data(None, ctypes.pointer(descriptor))

    assert session.queue.qsize() == 1
    assert session.missed == 2
    assert session.drop_reasons["queue_full"] == 2
    assert session.error is not None
    assert _drop_diagnostic(session) == "Capture callback did not process 2 frames: 2 collector packet queue overflow"


def test_pktmon_callback_counts_inflight_frames_during_graceful_stop():
    session = PacketMonitorSession()
    session._closing = True

    session._on_data(None, None)

    assert session.missed == 1
    assert session.drop_reasons["pending_at_stop"] == 1


def test_network_sensor_sums_windows_reported_missed_packets():
    frames = [SimpleNamespace(missed=7), SimpleNamespace(missed=0), SimpleNamespace(missed=3)]

    assert _driver_missed_packets(frames) == 10


def test_network_sensor_processes_reader_queue_after_capture_stops(monkeypatch, capsys):
    class FakeSession:
        def __init__(self):
            self.queue = HighWaterQueue(maxsize=10)
            self.queue.put_nowait(SimpleNamespace(missed=0))
            self.error = None
            self.missed = 0
            self.drop_reasons = {"pending_at_stop": 0}
            self.last_callback_exception = None
            self.callback_samples = 0
            self.callback_max_us = 0
            self.stop_preserved_queue = False

        def start(self, _name):
            pass

        def stop(self, *, discard_pending=True):
            self.stop_preserved_queue = not discard_pending

        def read(self, timeout=0):
            return self.queue.get(timeout=timeout)

    class FakeClient:
        def __init__(self, **_kwargs):
            pass

        def close(self):
            pass

    session = FakeSession()
    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", SECRET)
    monkeypatch.setattr(network_sensor, "PacketMonitorSession", lambda **_kwargs: session)
    monkeypatch.setattr(network_sensor, "watch_parent_pipe", lambda stop_event: stop_event.set())
    monkeypatch.setattr(network_sensor, "decode_frame", lambda _frame, _asset_id: None)
    monkeypatch.setattr(network_sensor.httpx, "Client", FakeClient)

    result = network_sensor.run_sensor(
        SimpleNamespace(
            interface_id="all",
            sensor_id="sensor-test",
            asset_id="host-test",
            api_url="http://127.0.0.1:8000",
        )
    )

    status = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert result == 0
    assert session.stop_preserved_queue is True
    assert status["packets_seen"] == 1
    assert status["frames_dropped"] == 0
    assert status["dropped"] == 0
    assert status["reader_queue_depth"] == 0


def test_network_capture_status_preserves_runtime_metrics():
    message = json.dumps(
        {
            "status": "running",
            "packets_seen": 100,
            "events_forwarded": 12,
            "events_coalesced": 34,
            "events_queued": 29,
            "frames_dropped": 5,
            "events_dropped": 3,
            "events_pending_at_stop": 2,
            "send_attempts": 4,
            "send_failures": 1,
            "last_send_error": "http_status_503",
            "reader_queue_depth": 6,
            "reader_queue_high_water": 19,
            "reader_queue_capacity": 10000,
            "callback_samples": 3,
            "callback_max_us": 42,
            "dropped": 2,
            "driver_missed": 8,
        }
    )
    child = SimpleNamespace(stdout=[message], poll=lambda: None)
    run = NetworkRun(
        sensor_id="network-loss-sensor",
        asset_id="network-loss-host",
        interface_id="all",
        interface_name="All local adapters",
        started_at=datetime.now(timezone.utc).isoformat(),
        process=child,
    )
    manager = NetworkCaptureManager()

    manager._watch(run)

    assert manager._snapshot(run)["driver_missed"] == 8
    assert manager._snapshot(run)["events_coalesced"] == 34
    assert manager._snapshot(run)["events_queued"] == 29
    assert manager._snapshot(run)["frames_dropped"] == 5
    assert manager._snapshot(run)["events_dropped"] == 3
    assert manager._snapshot(run)["events_pending_at_stop"] == 2
    assert manager._snapshot(run)["send_attempts"] == 4
    assert manager._snapshot(run)["send_failures"] == 1
    assert manager._snapshot(run)["last_send_error"] == "http_status_503"
    assert manager._snapshot(run)["reader_queue_depth"] == 6
    assert manager._snapshot(run)["reader_queue_high_water"] == 19
    assert manager._snapshot(run)["reader_queue_capacity"] == 10000
    assert manager._snapshot(run)["callback_samples"] == 3
    assert manager._snapshot(run)["callback_max_us"] == 42


def test_batch_failure_labels_are_sanitized():
    request = httpx.Request("POST", "http://127.0.0.1/api/events")
    response = httpx.Response(503, request=request)
    status_error = httpx.HTTPStatusError("response body must not escape", request=request, response=response)

    assert _batch_failure_label(status_error) == "http_status_503"
    assert _batch_failure_label(httpx.TimeoutException("sensitive request details")) == "request_timeout"
    assert _batch_failure_label(httpx.ConnectError("sensitive connection details")) == "connection_failed"
    assert _batch_failure_label(RuntimeError("untrusted server body")) == "invalid_acknowledgement"


def test_callback_sampling_is_bounded_and_includes_reader_queue_depth():
    session = PacketMonitorSession(queue_size=CALLBACK_SAMPLE_INTERVAL + 1)
    packet = b"bounded synthetic packet prefix"
    metadata = StreamMetadata()
    metadata.timestamp_100ns = int((now().timestamp() + 11644473600) * 10_000_000)
    metadata_size = ctypes.sizeof(StreamMetadata)
    data_size = metadata_size + len(packet)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(buffer, ctypes.byref(metadata), metadata_size)
    ctypes.memmove(ctypes.addressof(buffer) + metadata_size, packet, len(packet))
    descriptor = StreamDataDescriptor(ctypes.addressof(buffer), data_size, 0, metadata_size, len(packet), 0, 0)

    for _ in range(CALLBACK_SAMPLE_INTERVAL):
        session._on_data(None, ctypes.pointer(descriptor))

    for _ in range(100):
        session.queue.get_nowait()

    metrics = _capture_metrics(session)
    assert session.callback_samples == 1
    assert session.callback_max_us > 0
    assert metrics == {
        "reader_queue_depth": CALLBACK_SAMPLE_INTERVAL - 100,
        "reader_queue_high_water": CALLBACK_SAMPLE_INTERVAL,
        "reader_queue_capacity": CALLBACK_SAMPLE_INTERVAL + 1,
        "callback_samples": 1,
        "callback_max_us": session.callback_max_us,
    }


def test_flow_coalescer_preserves_distinct_scan_pairs_and_packet_counts():
    coalescer = FlowCoalescer(window_seconds=1, max_items=32)
    base = now()
    scan_events = []
    for index in range(12):
        scan_events.append(
            {
                "id": str(uuid4()),
                "timestamp": (base + timedelta(milliseconds=index * 10)).isoformat(),
                "source": "network",
                "event_type": "network_connection",
                "host": "capture-host",
                "src_ip": "198.51.100.77",
                "src_port": 49152,
                "dst_ip": "192.0.2.20",
                "dst_port": 4000 + index,
                "operation": "tcp_syn",
                "service": "tcp",
                "bytes_observed": 74,
            }
        )

    coalesced = 0
    for index, event in enumerate(scan_events):
        ready, combined = coalescer.add(event, 100 + index / 100)
        assert ready == []
        coalesced += combined
    repeated = {**scan_events[0], "id": str(uuid4()), "timestamp": (base + timedelta(milliseconds=150)).isoformat()}
    ready, combined = coalescer.add(repeated, 100.15)
    assert ready == []
    coalesced += combined

    emitted = coalescer.flush_expired(101.2)
    batch = Batch.model_validate({"events": emitted})
    by_port = {event.dst_port: event for event in batch.events}
    assert len(by_port) == 12
    assert coalesced == 1
    assert by_port[4000].observed_packets == 2
    assert by_port[4000].bytes_observed_total == 148
    assert by_port[4000].last_seen.isoformat() == repeated["timestamp"]
    assert all(event.observed_packets == 1 for port, event in by_port.items() if port != 4000)


def test_automation_score_uses_coalesced_packet_count_and_last_seen_time():
    first_seen = now()
    event = SimpleNamespace(
        timestamp=first_seen,
        host="capture-host",
        event_type="network_connection",
        payload={"observed_packets": 12, "last_seen": (first_seen + timedelta(seconds=1)).isoformat()},
    )

    score, features = automation_score([event])

    assert score == 25
    assert features[0]["feature"] == "Machine-speed event burst"
    assert features[0]["detail"] == "12 observations in 1.0s"


def test_pktmon_callback_accepts_metadata_at_the_start_of_the_buffer():
    session = PacketMonitorSession(queue_size=1)
    packet = b"bounded synthetic packet prefix"
    metadata = StreamMetadata()
    metadata.packet_group_id = 456
    metadata.timestamp_100ns = int((datetime.now(timezone.utc).timestamp() + 11644473600) * 10_000_000)
    metadata_size = ctypes.sizeof(StreamMetadata)
    assert metadata_size == 40
    assert StreamMetadata.timestamp_100ns.offset == 32
    data_size = metadata_size + len(packet)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(buffer, ctypes.byref(metadata), metadata_size)
    ctypes.memmove(ctypes.addressof(buffer) + metadata_size, packet, len(packet))
    descriptor = StreamDataDescriptor(ctypes.addressof(buffer), data_size, 0, metadata_size, len(packet), 0, 0)

    session._on_data(None, ctypes.pointer(descriptor))

    frame = session.read(timeout=0)
    assert frame.data == packet
    assert frame.packet_group_id == 456
    assert session.missed == 0

    invalid = StreamDataDescriptor(ctypes.addressof(buffer), data_size, 0, data_size, len(packet), 0, 0)
    session._on_data(None, ctypes.pointer(invalid))
    assert session.missed == 1
    assert session.drop_reasons["packet_range_out_of_bounds"] == 1


def test_pktmon_callback_accepts_live_descriptor_dimensions_from_windows():
    session = PacketMonitorSession(queue_size=1)
    packet = bytes(range(256)) + bytes(range(200))
    metadata = StreamMetadata()
    metadata.packet_group_id = 789
    captured_at = datetime.now(timezone.utc).timestamp()
    metadata.timestamp_100ns = int((captured_at + 11644473600) * 10_000_000)
    metadata_size = ctypes.sizeof(StreamMetadata)
    data_size = metadata_size + len(packet)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(buffer, ctypes.byref(metadata), metadata_size)
    ctypes.memmove(ctypes.addressof(buffer) + metadata_size, packet, len(packet))
    descriptor = StreamDataDescriptor(ctypes.addressof(buffer), data_size, 0, metadata_size, len(packet), 0, 0)

    session._on_data(None, ctypes.pointer(descriptor))

    frame = session.read(timeout=0)
    assert data_size == 496
    assert frame.data == packet
    assert frame.packet_length == 456
    assert frame.packet_group_id == 789
    assert abs(frame.timestamp_unix - captured_at) < 0.001
    assert session.missed == 0


def test_pktmon_callback_drop_diagnostic_names_the_rejected_range():
    session = PacketMonitorSession()
    session.drop_reasons["packet_range_out_of_bounds"] = 5

    assert _drop_diagnostic(session) == "Capture callback did not process 5 frames: 5 packet ranges beyond buffer"


def test_pktmon_overlap_diagnostic_includes_offsets_and_lengths_without_packet_bytes():
    session = PacketMonitorSession()
    data_size = 128
    buffer = ctypes.create_string_buffer(data_size)
    descriptor = StreamDataDescriptor(ctypes.addressof(buffer), data_size, 0, 0, 64, 0, 0)

    session._on_data(None, ctypes.pointer(descriptor))

    diagnostic = _drop_diagnostic(session)
    assert diagnostic == (
        "Capture callback did not process 1 frame: 1 overlapping packet and metadata ranges; "
        "sample data_size=128 packet=0+64/64 metadata=0+40"
    )


def test_network_analysis_detects_recon_burst_and_active_indicator(harness):
    client, factory, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    host = "network-test-host"
    assert (
        client.post(
            "/api/assets", headers=headers, json={"id": host, "kind": "endpoint", "authorized": True}
        ).status_code
        == 201
    )
    enrollment = client.post("/api/sensors", headers=headers, json={"id": "network-test-sensor", "asset_ids": [host]})
    assert enrollment.status_code == 201, enrollment.text
    with factory() as db:
        db.add(
            Indicator(
                kind="ip",
                value="192.0.2.20",
                source="reviewed-fixture",
                confidence=90,
                expires_at=now() + timedelta(days=1),
                allowlisted=False,
            )
        )
        db.commit()
    secret = enrollment.json()["secret"]
    events = []
    for port in range(4000, 4012):
        events.append(
            {
                "id": str(uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "network",
                "event_type": "network_connection",
                "host": host,
                "src_ip": "198.51.100.77",
                "src_port": 49152,
                "dst_ip": "192.0.2.20",
                "dst_port": port,
                "operation": "tcp_syn",
                "service": "tcp",
                "bytes_observed": 74,
            }
        )
    body = json.dumps({"events": events}, separators=(",", ":")).encode()
    ingested = client.post("/api/events", content=body, headers=sensor_headers("network-test-sensor", secret, body))
    assert ingested.status_code == 202, ingested.text
    with factory() as db:
        assert process_batch(db) == len(events)
    incidents = client.get("/api/incidents").json()
    assert incidents
    detail = client.get(f"/api/incidents/{incidents[0]['id']}").json()
    rules = {alert["rule_id"] for alert in detail["alerts"]}
    assert {"recon_burst", "network_ioc_match"}.issubset(rules)


def test_network_recon_requires_distinct_probes_and_ignores_nonunicast_noise(harness):
    _, factory, _ = harness
    operations = ["udp_datagram", "icmp_echo", "tls_client_hello"]
    cases = [(f"198.51.100.{10 + index}", 4000 + index, operations[index % len(operations)]) for index in range(12)]
    cases.extend(("203.0.113.25", 7000, "udp_datagram") for _ in range(12))
    cases.extend(("224.0.0.251", 5000 + index, "tcp_syn") for index in range(12))
    cases.extend(("255.255.255.255", 6000 + index, "tcp_syn") for index in range(12))

    with factory() as db:
        db.add(Asset(id="network-noise-host", kind="endpoint", authorized=True))
        db.flush()
        for index, (destination, port, operation) in enumerate(cases):
            event = Event(
                id=str(uuid4()),
                sensor_id="network-noise-sensor",
                timestamp=now() + timedelta(seconds=index),
                source="network",
                event_type="network_connection",
                host="network-noise-host",
                src_ip="198.51.100.77",
                dst_ip=destination,
                payload={"operation": operation, "dst_port": port},
                simulation=False,
            )
            db.add(event)
            db.flush()
            process_event(db, event)

        alerts = list(db.scalars(select(api.m.Alert)))
        assert not any(alert.rule_id == "recon_burst" for alert in alerts)


def test_network_analysis_ignores_allowlisted_and_expired_indicators(harness):
    _, factory, _ = harness
    with factory() as db:
        from sentinel.models import Asset

        db.add(Asset(id="network-ioc-control", kind="endpoint", authorized=True))
        db.flush()
        for value, allowlisted, expires in (
            ("203.0.113.77", True, now() + timedelta(days=1)),
            ("203.0.113.88", False, now() - timedelta(seconds=1)),
        ):
            db.add(
                Indicator(
                    kind="ip",
                    value=value,
                    source="reviewed-fixture",
                    confidence=95,
                    expires_at=expires,
                    allowlisted=allowlisted,
                )
            )
        db.flush()
        for value in ("203.0.113.77", "203.0.113.88"):
            event = Event(
                id=str(uuid4()),
                sensor_id="network-test-sensor",
                timestamp=now(),
                source="network",
                event_type="network_connection",
                host="network-ioc-control",
                src_ip="198.51.100.99",
                dst_ip=value,
                payload={"domain": None, "operation": "tcp_syn", "dst_port": 4000},
                simulation=False,
            )
            db.add(event)
            db.flush()
            process_event(db, event)
        alerts = list(db.scalars(select(api.m.Alert)))
        assert not any(alert.rule_id == "network_ioc_match" for alert in alerts)


class FakeApiFunction:
    def __init__(self, callback):
        self.callback = callback
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.callback(*args)


def fake_pktmon_api(calls, *, initialize_result=0, network_sources=(901, 902), enumerate_result=0):
    def write_handle(reference, value):
        ctypes.cast(reference, ctypes.POINTER(ctypes.c_void_p)).contents.value = value

    def initialize(_version, _reserved, out_handle):
        calls.append("initialize")
        if initialize_result == 0:
            write_handle(out_handle, 101)
        return initialize_result

    def create_session(_api, _name, out_handle):
        calls.append("create_session")
        write_handle(out_handle, 202)
        return 0

    def enumerate_sources(_api, source_kind, show_hidden, capacity, bytes_needed_ref, output):
        calls.append(("enumerate_sources", source_kind, show_hidden, capacity))
        needed = PacketMonitorDataSourceList.data_sources.offset + len(network_sources) * ctypes.sizeof(ctypes.c_void_p)
        ctypes.cast(bytes_needed_ref, ctypes.POINTER(ctypes.c_size_t)).contents.value = needed
        if enumerate_result:
            return enumerate_result
        if capacity < needed:
            return ctypes.c_int32(0x8007007A).value
        output_address = ctypes.cast(output, ctypes.c_void_p).value
        ctypes.c_uint32.from_address(output_address).value = len(network_sources)
        pointers = (ctypes.c_void_p * len(network_sources)).from_address(
            output_address + PacketMonitorDataSourceList.data_sources.offset
        )
        for index, pointer in enumerate(network_sources):
            pointers[index] = pointer
        return 0

    def add_source(_session, source_pointer):
        calls.append(("add_source", source_pointer))
        return 0

    def create_stream(_api, configuration, out_handle):
        config = ctypes.cast(configuration, ctypes.POINTER(RealtimeStreamConfiguration)).contents
        calls.append(("create_stream", config.truncation_size))
        write_handle(out_handle, 303)
        return 0

    def set_active(_session, enabled):
        calls.append(("active", enabled))
        return 0

    exports = {
        "PacketMonitorInitialize": FakeApiFunction(initialize),
        "PacketMonitorUninitialize": FakeApiFunction(lambda _handle: calls.append("uninitialize") or 0),
        "PacketMonitorCreateLiveSession": FakeApiFunction(create_session),
        "PacketMonitorCloseSessionHandle": FakeApiFunction(lambda _handle: calls.append("close_session") or 0),
        "PacketMonitorEnumDataSources": FakeApiFunction(enumerate_sources),
        "PacketMonitorAddSingleDataSourceToSession": FakeApiFunction(add_source),
        "PacketMonitorCreateRealtimeStream": FakeApiFunction(create_stream),
        "PacketMonitorAttachOutputToSession": FakeApiFunction(lambda *_args: calls.append("attach") or 0),
        "PacketMonitorSetSessionActive": FakeApiFunction(set_active),
        "PacketMonitorCloseRealtimeStream": FakeApiFunction(lambda _handle: calls.append("close_stream")),
    }
    return SimpleNamespace(**exports)


def test_pktmon_probe_checks_permission_without_creating_or_activating_a_capture(monkeypatch):
    calls = []
    api_stub = fake_pktmon_api(calls)
    monkeypatch.setattr(PacketMonitorSession, "_load_api", staticmethod(lambda: api_stub))
    assert PacketMonitorSession.probe() is True
    assert calls == [
        "initialize",
        "create_session",
        ("enumerate_sources", 1, 0, 4096),
        ("add_source", 901),
        ("add_source", 902),
        "close_session",
        "uninitialize",
    ]
    assert not any(isinstance(call, tuple) and call[0] == "active" for call in calls)


def test_pktmon_session_uses_bounded_stream_and_deactivates_on_stop():
    calls = []
    session = PacketMonitorSession(queue_size=1, truncation_size=9000, api=fake_pktmon_api(calls))
    session.start()
    assert calls.index(("add_source", 901)) < calls.index(("create_stream", 512))
    assert calls.index(("add_source", 902)) < calls.index(("create_stream", 512))
    assert ("create_stream", 512) in calls
    assert ("active", 1) in calls
    session.stop()
    assert calls[-4:] == [("active", 0), "close_stream", "close_session", "uninitialize"]


def test_pktmon_stop_can_preserve_reader_queue_for_graceful_drain():
    calls = []
    session = PacketMonitorSession(api=fake_pktmon_api(calls))
    session.start()
    frame = SimpleNamespace(data=b"bounded frame")
    session.queue.put_nowait(frame)

    session.stop(discard_pending=False)

    assert session.read(timeout=0) is frame
    assert session.drop_reasons["pending_at_stop"] == 0


def test_pktmon_stop_processes_callback_delivered_during_deactivation():
    calls = []
    api_stub = fake_pktmon_api(calls)
    packet = b"final callback frame"
    metadata = StreamMetadata()
    data_size = ctypes.sizeof(StreamMetadata) + len(packet)
    buffer = ctypes.create_string_buffer(data_size)
    ctypes.memmove(ctypes.addressof(buffer), ctypes.byref(metadata), ctypes.sizeof(metadata))
    ctypes.memmove(ctypes.addressof(buffer) + ctypes.sizeof(metadata), packet, len(packet))
    descriptor = StreamDataDescriptor(
        ctypes.addressof(buffer), data_size, 0, ctypes.sizeof(metadata), len(packet), 0, 0
    )
    session = PacketMonitorSession(api=api_stub)

    def deactivate_and_deliver_final_frame(_session_handle, enabled):
        calls.append(("active", enabled))
        if enabled == 0:
            session._on_data(None, ctypes.pointer(descriptor))
        return 0

    api_stub.PacketMonitorSetSessionActive = FakeApiFunction(deactivate_and_deliver_final_frame)
    session.start()

    session.stop(discard_pending=False)

    frame = session.read(timeout=0)
    assert frame.data == packet
    assert session.drop_reasons["pending_at_stop"] == 0
    assert calls[-4:] == [("active", 0), "close_stream", "close_session", "uninitialize"]


def test_pktmon_refuses_to_capture_without_network_interface_sources():
    calls = []
    session = PacketMonitorSession(api=fake_pktmon_api(calls, network_sources=()))

    try:
        session.start()
        raise AssertionError("Expected a fail-closed error when no NIC source is available")
    except PacketMonitorUnavailable as exc:
        assert "did not report any network-interface sources" in str(exc)

    assert "create_stream" not in [call[0] for call in calls if isinstance(call, tuple)]
    assert ("active", 1) not in calls
    assert calls[-2:] == ["close_session", "uninitialize"]


def test_pktmon_fails_closed_when_network_interface_enumeration_fails():
    calls = []
    denied = ctypes.c_int32(0x80070005).value
    session = PacketMonitorSession(api=fake_pktmon_api(calls, enumerate_result=denied))

    try:
        session.start()
        raise AssertionError("Expected a network-source enumeration error")
    except PacketMonitorUnavailable as exc:
        assert "administrator" in str(exc).lower()

    assert not any(isinstance(call, tuple) and call[0] == "create_stream" for call in calls)
    assert ("active", 1) not in calls
    assert calls[-2:] == ["close_session", "uninitialize"]


def test_pktmon_retries_a_larger_network_interface_list_buffer():
    calls = []
    sources = tuple(range(1000, 1600))
    session = PacketMonitorSession(api=fake_pktmon_api(calls, network_sources=sources))

    session.start()

    sizes = [call[3] for call in calls if isinstance(call, tuple) and call[0] == "enumerate_sources"]
    assert sizes == [
        4096,
        PacketMonitorDataSourceList.data_sources.offset + len(sources) * ctypes.sizeof(ctypes.c_void_p),
    ]
    assert sum(isinstance(call, tuple) and call[0] == "add_source" for call in calls) == len(sources)
    session.stop()


def test_pktmon_permission_error_is_actionable_and_fails_closed():
    calls = []
    denied = ctypes.c_int32(0x80070005).value
    session = PacketMonitorSession(api=fake_pktmon_api(calls, initialize_result=denied))
    try:
        session.start()
        raise AssertionError("Expected a permission error")
    except PacketMonitorUnavailable as exc:
        assert "administrator" in str(exc).lower()
        assert "KingsGuard Network Capture.cmd" in str(exc)
    assert "create_session" not in calls


def test_network_runner_uses_fixed_in_process_capture_and_stops_by_pipe(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-reach-the-collector")
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "must-not-reach-the-collector")
    assert "OPENAI_API_KEY" not in child_process_environment()
    assert "SENTINEL_DATABASE_URL" not in child_process_environment()
    manager = NetworkCaptureManager(project_root=tmp_path, python_executable="python-test.exe")
    monkeypatch.setattr(network_capture.os, "name", "nt")
    monkeypatch.setattr(PacketMonitorSession, "probe", staticmethod(lambda: True))
    captured = {}

    class Pipe:
        closed = False

        def close(self):
            self.closed = True

    class Child:
        stdin = Pipe()
        stdout = []

        def poll(self):
            return None

    child = Child()

    def fake_popen(args, **kwargs):
        captured.update(args=args, kwargs=kwargs)
        return child

    monkeypatch.setattr(network_capture.subprocess, "Popen", fake_popen)
    run = manager.start("network_sensor_1", "network_host_1", SECRET, "all", "All local adapters on this Windows PC")
    assert run["status"] == "starting"
    assert captured["args"][:3] == ["python-test.exe", "-m", "sentinel.network_sensor"]
    assert SECRET not in captured["args"]
    assert captured["kwargs"]["env"]["SENTINEL_SENSOR_SECRET"] == SECRET
    assert "OPENAI_API_KEY" not in captured["kwargs"]["env"]
    assert captured["kwargs"]["stdin"] == subprocess.PIPE
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["stdout"] == subprocess.PIPE
    assert "--interface-id" in captured["args"] and "all" in captured["args"]
    assert "tshark" not in " ".join(captured["args"]).lower()
    stopped = manager.stop("network_sensor_1")
    assert stopped["status"] == "stopping" and child.stdin.closed


def test_network_api_is_admin_scoped_and_audits_only_capture_choices(harness, monkeypatch):
    client, _, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    host = "network-api-host"
    assert client.post("/api/assets", headers=headers, json={"id": host, "authorized": True}).status_code == 201
    enrollment = client.post("/api/sensors", headers=headers, json={"id": "network-api-sensor", "asset_ids": [host]})
    assert enrollment.status_code == 201
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    monkeypatch.setattr(
        api.network_capture_manager,
        "list_interfaces",
        lambda: [{"id": "all", "name": "All local adapters on this Windows PC"}],
    )
    received = {}

    def start(sensor_id, asset_id, secret, interface_id, interface_name):
        received.update(locals())
        return {"sensor_id": sensor_id, "asset_id": asset_id, "interface_id": interface_id, "status": "starting"}

    monkeypatch.setattr(api.network_capture_manager, "start", start)
    body = {"sensor_id": "network-api-sensor", "interface_id": "all", "confirmed_authorized_network": True}
    started = client.post("/api/network/local/start", headers=headers, json=body)
    assert started.status_code == 202, started.text
    assert started.json()["run"]["status"] == "starting"
    assert received["asset_id"] == host and received["interface_id"] == "all"
    assert received["secret"] == enrollment.json()["secret"]
    assert received["secret"] not in started.text
    assert (
        client.post("/api/network/local/start", headers=headers, json={**body, "interface_id": "1"}).status_code == 422
    )
    assert (
        client.post("/api/network/local/start", headers=headers, json={**body, "promiscuous": True}).status_code == 422
    )

    signin(client, "analyst")
    denied = client.post("/api/network/local/start", headers=headers, json=body)
    assert denied.status_code == 403


def test_local_capture_enrollment_is_idempotent_scoped_and_keeps_secret_private(harness, monkeypatch):
    client, factory, _ = harness
    signin(client)
    headers = {"X-Sentinel-Request": "1"}
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    monkeypatch.setattr(
        api.network_capture_manager,
        "list_interfaces",
        lambda: [{"id": "all", "name": "All local adapters on this Windows PC"}],
    )

    missing_consent = client.post("/api/network/local/enroll", headers=headers, json={})
    assert missing_consent.status_code == 422

    enrolled = client.post("/api/network/local/enroll", headers=headers, json={"confirmed_local_asset": True})
    assert enrolled.status_code == 200, enrolled.text
    assert enrolled.json() == {
        "status": "ready",
        "asset_id": api.LOCAL_CAPTURE_ASSET_ID,
        "sensor_id": api.LOCAL_CAPTURE_SENSOR_ID,
        "created": True,
    }
    assert "secret" not in enrolled.text

    with factory() as db:
        asset = db.get(Asset, api.LOCAL_CAPTURE_ASSET_ID)
        sensor = db.get(Sensor, api.LOCAL_CAPTURE_SENSOR_ID)
        assert asset and asset.kind == "endpoint" and asset.authorized and not asset.protected
        assert sensor and sensor.enabled and sensor.asset_ids == [asset.id]
        sensor_secret = api.cipher().decrypt(sensor.secret_encrypted.encode()).decode()
        assert sensor_secret != sensor.secret_encrypted
        assert db.query(Audit).filter_by(operation="network.capture_host_enrolled").count() == 1

    forwarded = {}

    def start(sensor_id, asset_id, secret, interface_id, interface_name):
        forwarded.update(locals())
        return {"sensor_id": sensor_id, "asset_id": asset_id, "interface_id": interface_id, "status": "starting"}

    monkeypatch.setattr(api.network_capture_manager, "start", start)
    started = client.post(
        "/api/network/local/start",
        headers=headers,
        json={
            "sensor_id": api.LOCAL_CAPTURE_SENSOR_ID,
            "interface_id": "all",
            "confirmed_authorized_network": True,
        },
    )
    assert started.status_code == 202, started.text
    assert forwarded["secret"] == sensor_secret
    assert sensor_secret not in started.text

    repeated = client.post("/api/network/local/enroll", headers=headers, json={"confirmed_local_asset": True})
    assert repeated.status_code == 200
    assert repeated.json()["created"] is False
    with factory() as db:
        assert db.query(Audit).filter_by(operation="network.capture_host_enrolled").count() == 1


def test_local_capture_enrollment_rejects_conflicts_and_non_admins(harness, monkeypatch):
    client, factory, _ = harness
    headers = {"X-Sentinel-Request": "1"}
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))
    monkeypatch.setattr(
        api.network_capture_manager,
        "list_interfaces",
        lambda: [{"id": "all", "name": "All local adapters on this Windows PC"}],
    )
    signin(client, "analyst")
    assert (
        client.post("/api/network/local/enroll", headers=headers, json={"confirmed_local_asset": True}).status_code
        == 403
    )

    signin(client, "admin")
    conflict = client.post(
        "/api/assets",
        headers=headers,
        json={"id": api.LOCAL_CAPTURE_ASSET_ID, "kind": "endpoint", "authorized": False},
    )
    assert conflict.status_code == 201
    response = client.post("/api/network/local/enroll", headers=headers, json={"confirmed_local_asset": True})
    assert response.status_code == 409
    with factory() as db:
        assert db.get(Sensor, api.LOCAL_CAPTURE_SENSOR_ID) is None


def test_network_api_local_control_requires_windows_development_and_loopback(harness, monkeypatch):
    _, _, cfg = harness
    monkeypatch.setattr(api, "settings", lambda: cfg.model_copy(update={"environment": "development"}))
    monkeypatch.setattr(api.os, "name", "nt")
    local = SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))
    remote = SimpleNamespace(client=SimpleNamespace(host="192.0.2.10"))
    assert api.local_sensor_availability(local) == (True, None)
    allowed, reason = api.local_sensor_availability(remote)
    assert allowed is False and "local browser" in reason


def test_network_api_reports_admin_requirement_without_starting_capture(harness, monkeypatch):
    client, _, _ = harness
    signin(client)
    monkeypatch.setattr(api, "local_sensor_availability", lambda _request: (True, None))

    def unavailable():
        raise PacketMonitorUnavailable(
            "Packet capture needs Windows administrator permission. Double-click “KingsGuard Network Capture.cmd” in the project folder and approve the Windows prompt."
        )

    monkeypatch.setattr(api.network_capture_manager, "list_interfaces", unavailable)
    status = client.get("/api/network/local")
    assert status.status_code == 200
    assert status.json()["available"] is False
    assert "administrator" in status.json()["reason"].lower()
    start = client.post(
        "/api/network/local/start",
        headers={"X-Sentinel-Request": "1"},
        json={
            "sensor_id": "not-needed-before-prerequisite-check",
            "interface_id": "all",
            "confirmed_authorized_network": True,
        },
    )
    assert start.status_code == 503


def test_network_capture_documentation_covers_builtin_tool_privacy_elevation_and_scope():
    root = Path(__file__).resolve().parents[2]
    docs = "\n".join(
        (root / name).read_text(encoding="utf-8")
        for name in (
            "README.md",
            "ARCHITECTURE.md",
            "SECURITY.md",
            "THREAT_MODEL.md",
            "TESTING.md",
            "DEPLOYMENT.md",
            "WINDOWS_SENSOR.md",
            "scripts/run_network_capture_admin.ps1",
            "KingsGuard Network Capture.cmd",
        )
    )
    lower = docs.lower()
    assert "pktmon" in lower and "administrator" in lower
    assert "mirror port" in lower or "gateway" in lower
    assert "payload" in lower and "512" in lower
    assert "sentinel_tshark_path" not in lower
    assert "install wireshark for windows" not in lower
    assert "separately installed `tshark.exe`" not in lower
    if os.name == "nt":
        parser_check = (
            "$files=@('scripts\\run_network_capture_admin.ps1','scripts\\stop.ps1','scripts\\dev.ps1'); "
            "foreach($file in $files){$tokens=$null;$errors=$null;"
            "$null=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) $file),[ref]$tokens,[ref]$errors);"
            "if($errors.Count){throw ($file+': '+($errors|ForEach-Object Message -join '; '))}}; "
            "Write-Output 'KINGSGUARD_POWERSHELL_PARSE_OK'"
        )
        parsed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", parser_check],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert parsed.returncode == 0, parsed.stderr
        assert "KINGSGUARD_POWERSHELL_PARSE_OK" in parsed.stdout

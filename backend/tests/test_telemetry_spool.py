import os

import pytest
from cryptography.fernet import Fernet

from sentinel.telemetry_spool import (
    EncryptedEventSpool,
    TelemetrySpoolCorrupt,
    TelemetrySpoolError,
    TelemetrySpoolFull,
    _dpapi_protect,
    _dpapi_unprotect,
)


def make_spool(path, *, max_bytes=1024 * 1024):
    cipher = Fernet(Fernet.generate_key())
    return EncryptedEventSpool(
        path,
        "sensor-7",
        "asset-7",
        max_bytes=max_bytes,
        protect=cipher.encrypt,
        unprotect=cipher.decrypt,
    )


def sample_event(event_id="event-1", **extra):
    return {"id": event_id, "host": "asset-7", "user": "alice", "timestamp": "2026-11-25T12:00:00+00:00", **extra}


def test_spool_encrypts_event_content_and_round_trips(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    events = [sample_event(command_line="private command value")]

    result = spool.enqueue(events)
    path = next((tmp_path / "outbox").glob("*.kgspool"))

    assert result == {"events": 1, "added": True}
    assert b"private command value" not in path.read_bytes()
    assert b"alice" not in path.read_bytes()
    assert spool._decode(path, 1) == events
    assert spool.stats()["events"] == 1


def test_spool_ciphertext_bound_allows_fernet_expansion_for_large_valid_batch(tmp_path):
    spool = make_spool(tmp_path / "outbox", max_bytes=8 * 1024 * 1024)
    events = [sample_event(large_field="x" * 1_700_000)]

    spool.enqueue(events)
    path = next((tmp_path / "outbox").glob("*.kgspool"))

    assert len(path.read_bytes()) > 2 * 1024 * 1024 + 64 * 1024
    assert spool._decode(path, 1) == events


def test_spool_enqueue_is_idempotent_for_the_same_batch(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    events = [sample_event()]

    assert spool.enqueue(events)["added"] is True
    assert spool.enqueue(events)["added"] is False
    assert spool.stats()["batches"] == 1


def test_spool_keeps_batch_after_failed_send_then_deletes_after_full_ack(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    events = [sample_event(), sample_event("event-2")]
    spool.enqueue(events)

    def offline(_events):
        raise OSError("network unavailable")

    with pytest.raises(OSError, match="network unavailable"):
        spool.flush(offline)
    assert spool.stats()["events"] == 2

    result = spool.flush(lambda batch: {"status": "queued", "accepted": 1, "duplicates": 1})
    assert result["acknowledged_events"] == 2
    assert result["events"] == 0
    assert result["batches"] == 0


def test_spool_does_not_delete_a_partially_acknowledged_batch(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    spool.enqueue([sample_event(), sample_event("event-2")])

    with pytest.raises(TelemetrySpoolError, match="did not acknowledge every event"):
        spool.flush(lambda _batch: {"status": "queued", "accepted": 1, "duplicates": 0})
    assert spool.stats()["events"] == 2


def test_spool_rejects_corrupt_or_tampered_ciphertext_and_preserves_it(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    spool.enqueue([sample_event()])
    path = next((tmp_path / "outbox").glob("*.kgspool"))
    path.write_bytes(b"tampered")

    with pytest.raises(TelemetrySpoolCorrupt, match="authenticated or decoded"):
        spool.flush(lambda _events: {"status": "queued", "accepted": 1, "duplicates": 0})
    assert path.exists()


def test_spool_capacity_failure_does_not_write_a_partial_batch(tmp_path):
    spool = make_spool(tmp_path / "outbox", max_bytes=1)

    with pytest.raises(TelemetrySpoolFull, match="full"):
        spool.enqueue([sample_event()])
    assert spool.stats()["events"] == 0


def test_spool_rejects_wrong_asset_scope_and_invalid_configuration(tmp_path):
    spool = make_spool(tmp_path / "outbox")
    with pytest.raises(ValueError, match="outside its enrolled asset"):
        spool.enqueue([{"id": "event-1", "host": "other-host"}])
    with pytest.raises(ValueError, match="Sensor spool size"):
        EncryptedEventSpool(tmp_path / "other", "sensor-7", "asset-7", max_bytes=0)


@pytest.mark.skipif(os.name != "nt", reason="Windows DPAPI is available only on Windows")
def test_windows_dpapi_protects_and_restores_sensor_bytes():
    value = b"normalized KingsGuard event content"

    protected = _dpapi_protect(value)

    assert protected != value
    assert value not in protected
    assert _dpapi_unprotect(protected) == value

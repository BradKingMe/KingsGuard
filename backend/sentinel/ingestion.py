import hashlib
import hmac
import time
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from fastapi import HTTPException
from sqlalchemy import select

from .models import Asset, Event, Replay, Sensor, now
from .security import audit, cipher, rate_limit, redact


def authenticate_sensor(db, headers, body):
    sensor_id = headers.get("x-sensor-id", "")
    sensor = db.get(Sensor, sensor_id)
    if not sensor or not sensor.enabled:
        raise HTTPException(401, "Invalid sensor signature")
    timestamp, nonce = headers.get("x-sensor-timestamp", ""), headers.get("x-sensor-nonce", "")
    try:
        if abs(time.time() - int(timestamp)) > 300 or not 16 <= len(nonce) <= 80:
            raise ValueError()
    except ValueError:
        raise HTTPException(401, "Expired or invalid signature") from None
    signing_input = timestamp.encode() + b"." + nonce.encode() + b"." + body
    secret = cipher().decrypt(sensor.secret_encrypted.encode())
    expected = hmac.new(secret, signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, headers.get("x-sensor-signature", "")):
        raise HTTPException(401, "Invalid sensor signature")
    rate_limit(db, f"sensor:{sensor.id}", 120)
    replay_key = f"{sensor.id}:{nonce}"
    if db.get(Replay, replay_key):
        raise HTTPException(409, "Signature nonce already used")
    db.add(Replay(key=replay_key, expires_at=now() + timedelta(minutes=10)))
    sensor.last_seen = now()
    return sensor


def ingest(db, batch, sensor_id, asset_ids, simulation=False):
    inserted, duplicates = 0, 0
    # Atomic batch: reject every event when any host is outside the enrolled scope.
    for event in batch.events:
        asset = db.get(Asset, event.host)
        if event.host not in asset_ids or not asset or not asset.authorized:
            raise HTTPException(403, f"Host is not enrolled for this sensor: {event.host}")
        if event.source == "simulation" and not simulation:
            raise HTTPException(422, "Simulation source is reserved for the lab")
    for normalized in batch.events:
        payload = redact(normalized.model_dump(mode="json"))
        event_id = str(uuid5(NAMESPACE_URL, f"sentinel:{sensor_id}:{normalized.id}"))
        payload["id"] = event_id
        existing = db.scalar(select(Event).where(Event.id == event_id))
        if existing:
            if existing.payload != payload:
                raise HTTPException(409, "Event ID was already used with different data")
            duplicates += 1
            continue
        db.add(
            Event(
                id=event_id,
                sensor_id=sensor_id,
                timestamp=normalized.timestamp,
                source=normalized.source,
                event_type=normalized.event_type.value,
                host=normalized.host,
                user=normalized.user,
                src_ip=normalized.src_ip,
                dst_ip=normalized.dst_ip,
                payload=payload,
                simulation=simulation,
            )
        )
        asset = db.get(Asset, normalized.host)
        asset.last_seen = now()
        inserted += 1
        db.flush()
    audit(
        db,
        f"sensor:{sensor_id}",
        "events.ingested",
        {"accepted": inserted, "duplicates": duplicates, "simulation": simulation},
    )
    return {"accepted": inserted, "duplicates": duplicates, "status": "queued"}

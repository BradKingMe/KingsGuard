"""Authenticated, acknowledged transport shared by KingsGuard sensor agents."""

import hashlib
import hmac
import json
import time
from urllib.parse import urlparse
from uuid import uuid4

from .telemetry_spool import TelemetrySpoolCorrupt, TelemetrySpoolError, TelemetrySpoolFull


def validate_sensor_url(value):
    parsed = urlparse(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Sensor API URL has an invalid port") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("Sensor API URL must be a bare HTTP(S) origin without credentials")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Non-loopback sensor ingestion requires HTTPS")
    return f"{parsed.scheme}://{parsed.netloc}"


def sensor_headers(sensor_id, secret, body, timestamp=None, nonce=None):
    stamp = str(timestamp if timestamp is not None else int(time.time()))
    request_nonce = nonce or str(uuid4())
    message = stamp.encode() + b"." + request_nonce.encode() + b"." + body
    signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Sensor-Id": sensor_id,
        "X-Sensor-Timestamp": stamp,
        "X-Sensor-Nonce": request_nonce,
        "X-Sensor-Signature": signature,
    }


def send_batch(client, api_url, sensor_id, secret, events):
    body = json.dumps({"events": events}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = client.post(
        api_url.rstrip("/") + "/api/events", content=body, headers=sensor_headers(sensor_id, secret, body)
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict) or result.get("status") != "queued":
        raise RuntimeError("KingsGuard did not confirm that the signed event batch was queued")
    accepted = result.get("accepted")
    duplicates = result.get("duplicates")
    if (
        isinstance(accepted, bool)
        or not isinstance(accepted, int)
        or isinstance(duplicates, bool)
        or not isinstance(duplicates, int)
        or accepted < 0
        or duplicates < 0
        or accepted + duplicates != len(events)
    ):
        raise RuntimeError("KingsGuard did not acknowledge every event in the signed batch")
    return result


def send_heartbeat(client, api_url, sensor_id, secret, outbox=None):
    body = b"{}" if outbox is None else json.dumps(outbox, separators=(",", ":"), sort_keys=True).encode("utf-8")
    response = client.post(
        api_url.rstrip("/") + "/api/sensors/heartbeat",
        content=body,
        headers=sensor_headers(sensor_id, secret, body),
    )
    response.raise_for_status()
    result = response.json()
    if not isinstance(result, dict) or result.get("status") != "ok" or result.get("sensor_id") != sensor_id:
        raise RuntimeError("KingsGuard did not confirm the signed sensor heartbeat")


def heartbeat_outbox_status(spool, error=None):
    error_code = (
        "spool_full"
        if isinstance(error, TelemetrySpoolFull)
        else "spool_corrupt"
        if isinstance(error, TelemetrySpoolCorrupt)
        else "spool_error"
        if isinstance(error, TelemetrySpoolError)
        else None
    )
    status = {
        "outbox_events": None,
        "outbox_bytes": None,
        "outbox_capacity_bytes": None,
        "outbox_batches": None,
        "outbox_error": error_code,
    }
    try:
        stats = spool.stats()
        status.update(
            {
                "outbox_events": stats["events"],
                "outbox_bytes": stats["bytes"],
                "outbox_capacity_bytes": stats["capacity_bytes"],
                "outbox_batches": stats["batches"],
            }
        )
    except TelemetrySpoolCorrupt:
        status["outbox_error"] = "spool_corrupt"
    except (TelemetrySpoolError, OSError):
        status["outbox_error"] = "spool_error"
    return status

"""Minimize selected Suricata EVE records into KingsGuard network events."""

import hashlib
import ipaddress
import json
import re
from datetime import datetime
from uuid import NAMESPACE_URL, uuid5

from pydantic import ValidationError

from ..schemas import NormalizedEvent

MAX_EVE_LINE_BYTES = 64 * 1024
_ASSET_ID = re.compile(r"^[a-zA-Z0-9_.:@-]{1,120}$")
_SENSOR_ID = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")


def _string(value, name, maximum, *, required=False):
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Suricata {name} is invalid")
    result = value.strip()
    if not result and not required:
        return None
    if not result or len(result) > maximum or any(ord(char) < 32 for char in result):
        raise ValueError(f"Suricata {name} is invalid")
    return result


def _ip(value, name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Suricata {name} is invalid")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"Suricata {name} is invalid") from exc


def _port(value, name):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"Suricata {name} is invalid")
    return value


def _flow_id(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("Suricata flow ID is invalid")
    result = str(value)
    if not re.fullmatch(r"[0-9]{1,20}", result):
        raise ValueError("Suricata flow ID is invalid")
    return result


def _timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Suricata timestamp is invalid")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Suricata timestamp is invalid") from exc
    if result.tzinfo is None:
        raise ValueError("Suricata timestamp must include a timezone")
    return result.isoformat()


def _base_event(record, sensor_id, asset_id, raw_line):
    digest = hashlib.sha256(raw_line.strip().encode("utf-8")).hexdigest()
    event_id = uuid5(NAMESPACE_URL, f"kingsguard:suricata:{sensor_id}:{digest}")
    protocol = record.get("proto")
    app_proto = record.get("app_proto")
    service = _string(app_proto or protocol, "service", 120)
    service = service.lower() if service else None
    return {
        "id": str(event_id),
        "timestamp": _timestamp(record.get("timestamp")),
        "source": "network",
        "host": asset_id,
        "src_ip": _ip(record.get("src_ip"), "source address"),
        "src_port": _port(record.get("src_port"), "source port"),
        "dst_ip": _ip(record.get("dest_ip"), "destination address"),
        "dst_port": _port(record.get("dest_port"), "destination port"),
        "service": service,
        "flow_id": _flow_id(record.get("flow_id")),
    }


def normalize_eve_line(line, *, sensor_id, asset_id):
    """Return a schema-validated event or None for EVE types outside the safe allowlist.

    Only alert, DNS query and TLS server-name metadata are retained. Payload,
    HTTP, file, SSH and arbitrary nested Suricata fields are intentionally omitted.
    """
    if not isinstance(line, str):
        raise ValueError("Suricata EVE record exceeds the safe 64 KiB line limit")
    try:
        encoded_line = line.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Suricata EVE record is not valid UTF-8") from exc
    if len(encoded_line) > MAX_EVE_LINE_BYTES:
        raise ValueError("Suricata EVE record exceeds the safe 64 KiB line limit")
    if not isinstance(sensor_id, str) or not _SENSOR_ID.fullmatch(sensor_id):
        raise ValueError("Suricata sensor ID is invalid")
    if not isinstance(asset_id, str) or not _ASSET_ID.fullmatch(asset_id):
        raise ValueError("Suricata asset ID is invalid")
    try:
        record = json.loads(line)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Suricata EVE record is not valid JSON") from exc
    if not isinstance(record, dict):
        raise ValueError("Suricata EVE record must be a JSON object")

    kind = record.get("event_type")
    if not isinstance(kind, str):
        raise ValueError("Suricata event type is invalid")
    if kind not in {"alert", "dns", "tls"}:
        return None
    event = _base_event(record, sensor_id, asset_id, line)
    if kind == "alert":
        alert = record.get("alert")
        if not isinstance(alert, dict):
            raise ValueError("Suricata alert details are missing")
        signature_id = alert.get("signature_id")
        if isinstance(signature_id, bool) or not isinstance(signature_id, int) or not 1 <= signature_id <= 4_294_967_295:
            raise ValueError("Suricata signature ID is invalid")
        severity = alert.get("severity")
        if severity is not None and (
            isinstance(severity, bool) or not isinstance(severity, int) or not 1 <= severity <= 4
        ):
            raise ValueError("Suricata alert priority is invalid")
        event.update(
            event_type="network_alert",
            operation="suricata_alert",
            outcome=f"priority_{severity}" if severity is not None else "unknown",
            signature_id=signature_id,
            signature=_string(alert.get("signature"), "signature", 512, required=True),
            signature_category=_string(alert.get("category"), "signature category", 160),
            network_severity=severity,
        )
    elif kind == "dns":
        dns = record.get("dns")
        if not isinstance(dns, dict) or dns.get("type") != "query":
            return None
        domain = _string(dns.get("rrname"), "DNS query name", 253, required=True).rstrip(".").lower()
        if not domain or len(domain) > 253:
            raise ValueError("Suricata DNS query name is invalid")
        event.update(event_type="dns_query", operation="dns_query", domain=domain, service="dns")
    else:
        tls = record.get("tls")
        if not isinstance(tls, dict):
            return None
        server_name = tls.get("sni") or tls.get("server_name")
        if server_name is None:
            return None
        domain = _string(server_name, "TLS server name", 253, required=True).rstrip(".").lower()
        if not domain or len(domain) > 253:
            raise ValueError("Suricata TLS server name is invalid")
        event.update(
            event_type="network_connection",
            operation="tls_client_hello",
            domain=domain,
            service="tls",
        )

    try:
        return NormalizedEvent.model_validate(event).model_dump(mode="json")
    except ValidationError as exc:
        raise ValueError("Suricata record does not match the normalized event schema") from exc

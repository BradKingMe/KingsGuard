"""Normalize allowlisted Windows Defender Firewall log fields."""

import hashlib
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from uuid import NAMESPACE_URL, uuid5

REQUIRED_FIELDS = {"date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port"}
ALLOWED_ACTIONS = {"ALLOW", "DROP"}
ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV4", "ICMPV6"}
MAX_FIELDS = 64
MAX_LINE_LENGTH = 8192


def validate_fields(fields):
    if (
        not isinstance(fields, list)
        or not 1 <= len(fields) <= MAX_FIELDS
        or any(
            not isinstance(field, str)
            or not field.isascii()
            or not 1 <= len(field) <= 32
            or not field.replace("-", "").isalnum()
            for field in fields
        )
    ):
        raise ValueError("Windows Firewall log has an unsupported field layout")
    if len(fields) != len(set(fields)) or not REQUIRED_FIELDS.issubset(fields):
        raise ValueError("Windows Firewall log has an unsupported field layout")
    return fields


def parse_metadata(fields_line, time_format_line):
    """Validate the two Windows firewall log headers used for timestamped records."""
    if not isinstance(fields_line, str) or not fields_line.startswith("#Fields:"):
        raise ValueError("Windows Firewall log is missing its #Fields header")
    fields = validate_fields(fields_line[len("#Fields:") :].strip().split())
    if time_format_line not in {"Local", "UTC"}:
        raise ValueError("Windows Firewall log must declare #Time Format: Local or UTC")
    return fields, time_format_line


def _ip(value):
    if not value or value == "-":
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _port(value):
    if not value or value == "-":
        return None
    try:
        result = int(value)
    except ValueError:
        return None
    return result if 1 <= result <= 65535 else None


def _timestamp(date, time, time_format, current_time):
    try:
        local_value = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None
    if time_format == "UTC":
        result = local_value.replace(tzinfo=timezone.utc)
    elif time_format == "Local":
        result = local_value.astimezone().astimezone(timezone.utc)
    else:
        return None
    if result > current_time + timedelta(minutes=5):
        return None
    if result < current_time - timedelta(days=30):
        return None
    return result


def normalize_firewall_record(line, fields, time_format, asset_id, file_identity, offset, current_time=None):
    """Return minimal connection telemetry for an ALLOW or DROP record."""
    if not isinstance(line, str) or not line or len(line) > MAX_LINE_LENGTH:
        return None
    try:
        validate_fields(fields)
    except ValueError:
        return None
    values = line.split()
    if len(values) != len(fields):
        return None
    row = dict(zip(fields, values, strict=True))
    action = row.get("action", "").upper()
    protocol = row.get("protocol", "").upper()
    if action not in ALLOWED_ACTIONS or protocol not in ALLOWED_PROTOCOLS:
        return None
    source_ip, destination_ip = _ip(row.get("src-ip")), _ip(row.get("dst-ip"))
    if not source_ip or not destination_ip:
        return None
    current_time = current_time or datetime.now(timezone.utc)
    timestamp = _timestamp(row.get("date"), row.get("time"), time_format, current_time)
    if timestamp is None:
        return None
    direction = row.get("path", "").upper()
    if direction not in {"SEND", "RECEIVE"}:
        direction = None
    raw_hash = hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()
    event_key = f"kingsguard-windows-firewall:{file_identity}:{offset}:{raw_hash}"
    return {
        "id": str(uuid5(NAMESPACE_URL, event_key)),
        "timestamp": timestamp.isoformat(),
        "source": "firewall",
        "event_type": "network_connection",
        "host": asset_id,
        "src_ip": source_ip,
        "src_port": _port(row.get("src-port")),
        "dst_ip": destination_ip,
        "dst_port": _port(row.get("dst-port")),
        "operation": f"windows_firewall:{action.lower()}:{direction.lower()}"
        if direction
        else f"windows_firewall:{action.lower()}",
        "outcome": "allowed" if action == "ALLOW" else "blocked",
    }

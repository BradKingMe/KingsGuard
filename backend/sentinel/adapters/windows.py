from datetime import datetime, timezone
from ipaddress import ip_address
from uuid import NAMESPACE_URL, uuid5

CHANNEL_SOURCES = {
    "Security": "windows",
    "System": "windows",
    "Microsoft-Windows-Sysmon/Operational": "sysmon",
    "Microsoft-Windows-Windows Defender/Operational": "edr",
}

EVENT_TYPES = {
    "Security": {
        4624: ("auth_success", "success"),
        4625: ("auth_failure", "failure"),
        4672: ("privilege_change", None),
        4688: ("process_start", None),
        4697: ("service_create", None),
        4698: ("scheduled_task", None),
        4720: ("persistence", None),
        4728: ("privilege_change", None),
        4732: ("privilege_change", None),
        4756: ("privilege_change", None),
    },
    "System": {7045: ("service_create", None)},
    "Microsoft-Windows-Sysmon/Operational": {
        1: ("process_start", None),
        3: ("network_connection", None),
        12: ("persistence", None),
        13: ("persistence", None),
        14: ("persistence", None),
        22: ("dns_query", None),
    },
    "Microsoft-Windows-Windows Defender/Operational": {
        1116: ("edr_alert", "detected"),
        1117: ("edr_alert", "remediated"),
        1118: ("edr_alert", "remediation_failed"),
        1119: ("edr_alert", "critical_error"),
        1121: ("edr_alert", "blocked"),
        1122: ("edr_alert", "audit"),
        1123: ("edr_alert", "blocked"),
        1124: ("edr_alert", "audit"),
        1125: ("edr_alert", "audit"),
        1126: ("edr_alert", "blocked"),
        1127: ("edr_alert", "blocked"),
        1128: ("edr_alert", "audit"),
        5001: ("edr_alert", "protection_disabled"),
        5008: ("edr_alert", "engine_error"),
    },
}


def _value(fields, *names, max_length=None):
    for name in names:
        value = fields.get(name)
        if value is not None:
            value = str(value).strip()
            value = "".join(char for char in value if char.isprintable())
            if value and value not in {"-", "N/A", "<unknown>"} and (max_length is None or len(value) <= max_length):
                return value
    return None


def _ip(value):
    if not value:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def normalize_windows_record(record, asset_id, include_command_line=False):
    """Map a small allowlist of Event Log fields into the shared event schema."""
    if not isinstance(record, dict):
        return None
    channel = record.get("channel")
    event_id = record.get("event_id")
    if channel not in EVENT_TYPES or not isinstance(event_id, int):
        return None
    classification = EVENT_TYPES[channel].get(event_id)
    if not classification:
        return None

    try:
        record_id = int(record["record_id"])
        created = datetime.fromisoformat(str(record["time_created"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return None
    if record_id < 0 or created.tzinfo is None:
        return None

    computer = _value({"computer": record.get("computer")}, "computer", max_length=256) or "unknown"
    fields = record.get("event_data") or {}
    if not isinstance(fields, dict):
        fields = {}
    event_type, outcome = classification
    if channel == "Microsoft-Windows-Windows Defender/Operational":
        return {
            "id": str(uuid5(NAMESPACE_URL, f"kingsguard-windows:{channel}:{computer}:{record_id}")),
            "timestamp": created.astimezone(timezone.utc).isoformat(),
            "source": "edr",
            "event_type": event_type,
            "host": asset_id,
            "user": None,
            "src_ip": None,
            "dst_ip": None,
            "dst_port": None,
            "process": None,
            "parent_process": None,
            "command_line": None,
            "domain": None,
            "operation": f"windows_defender_event_id:{event_id}",
            "outcome": outcome,
            "service": None,
        }
    image = _value(fields, "Image", "NewProcessName", "ProcessName", max_length=300)
    command_line = (
        _value(fields, "CommandLine", "ProcessCommandLine", max_length=2000) if include_command_line else None
    )
    user = _value(fields, "TargetUserName", "SubjectUserName", "MemberName", "User", max_length=160)
    domain = _value(fields, "QueryName", max_length=253)
    operation_detail = _value(fields, "TargetObject", "GroupName", "TaskName", max_length=96)
    operation = f"windows_event_id:{event_id}"
    if operation_detail:
        operation = f"{operation}:{operation_detail}"
    port_text = _value(fields, "DestinationPort", "DestPort", max_length=5)
    try:
        port = int(port_text) if port_text else None
        if port is not None and not 1 <= port <= 65535:
            port = None
    except ValueError:
        port = None

    event_key = f"kingsguard-windows:{channel}:{computer}:{record_id}"
    return {
        "id": str(uuid5(NAMESPACE_URL, event_key)),
        "timestamp": created.astimezone(timezone.utc).isoformat(),
        "source": CHANNEL_SOURCES[channel],
        "event_type": event_type,
        "host": asset_id,
        "user": user,
        "src_ip": _ip(_value(fields, "IpAddress", "SourceIp", "SourceAddress")),
        "dst_ip": _ip(_value(fields, "DestinationIp", "DestinationAddress")),
        "dst_port": port,
        "process": image,
        "parent_process": _value(fields, "ParentImage", "ParentProcessName", max_length=300),
        "command_line": command_line,
        "domain": domain,
        "operation": operation,
        "outcome": outcome,
        "service": _value(fields, "ServiceName", "ServiceFileName", "ImagePath", max_length=120),
    }

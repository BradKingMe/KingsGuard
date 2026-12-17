"""Narrow, local controls for the Microsoft Defender Antivirus already installed on Windows."""

import base64
import ctypes
import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATUS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$s = Get-MpComputerStatus
[ordered]@{
    antivirus_enabled = $s.AntivirusEnabled
    realtime_protection_enabled = $s.RealTimeProtectionEnabled
    on_access_protection_enabled = $s.OnAccessProtectionEnabled
    behavior_monitor_enabled = $s.BehaviorMonitorEnabled
    ioav_protection_enabled = $s.IoavProtectionEnabled
    running_mode = $s.AMRunningMode
    signature_age_days = $s.AntivirusSignatureAge
    signature_version = $s.AntivirusSignatureVersion
    signature_updated_at = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
    quick_scan_started_at = if ($s.QuickScanStartTime) { $s.QuickScanStartTime.ToUniversalTime().ToString('o') } else { $null }
    quick_scan_finished_at = if ($s.QuickScanEndTime) { $s.QuickScanEndTime.ToUniversalTime().ToString('o') } else { $null }
    full_scan_started_at = if ($s.FullScanStartTime) { $s.FullScanStartTime.ToUniversalTime().ToString('o') } else { $null }
    full_scan_finished_at = if ($s.FullScanEndTime) { $s.FullScanEndTime.ToUniversalTime().ToString('o') } else { $null }
} | ConvertTo-Json -Compress
""".strip()

ACTION_SCRIPTS = {
    "quick_scan": "Start-MpScan -ScanType QuickScan",
    "update_signatures": "Update-MpSignature",
}
POWERSHELL_TIMEOUT_SECONDS = 12
MAX_STATUS_BYTES = 16_384
ACTIVITY_WINDOW_DAYS = 30
ACTIVITY_QUERY_LIMIT = 250
MAX_ACTIVITY_EVENTS = 100
MAX_ACTIVITY_BYTES = 64_000
ACTIVITY_EVENTS = {
    1000: ("scan", "started", "Defender scan started"),
    1001: ("scan", "completed", "Defender scan completed"),
    1002: ("scan", "cancelled", "Defender scan was cancelled"),
    1006: ("threat", "detected", "Defender reported a threat detection"),
    1007: ("threat", "action_reported", "Defender reported a protection action"),
    1008: ("threat", "action_failed", "Defender reported a failed protection action"),
    1116: ("threat", "detected", "Defender reported a threat detection"),
    1117: ("threat", "action_reported", "Defender reported a protection action"),
    1118: ("threat", "action_failed", "Defender reported a failed protection action"),
    1119: ("threat", "critical_action_failure", "Defender reported a critical protection action failure"),
    3002: ("protection", "feature_failed", "A Defender real-time protection feature reported an error"),
    3007: ("protection", "feature_recovered", "A Defender real-time protection feature recovered"),
    5000: ("protection", "realtime_enabled", "Defender real-time protection was enabled"),
    5001: ("protection", "realtime_disabled", "Defender real-time protection was disabled"),
    5007: ("configuration", "changed", "Defender configuration changed"),
    5008: ("protection", "engine_failed", "Defender reported an engine failure"),
}
ACTIVITY_EVENT_IDS = tuple(ACTIVITY_EVENTS)

ACTIVITY_SCRIPT = rf"""
$ErrorActionPreference = 'Stop'
$since = (Get-Date).AddDays(-{ACTIVITY_WINDOW_DAYS})
$ids = @({",".join(str(event_id) for event_id in ACTIVITY_EVENT_IDS)})
$events = @()
try {{
    $events = @(Get-WinEvent -FilterHashtable @{{
        LogName = 'Microsoft-Windows-Windows Defender/Operational'
        Id = $ids
        StartTime = $since
    }} -MaxEvents {ACTIVITY_QUERY_LIMIT} -ErrorAction Stop | ForEach-Object {{
        $eventId = [int]$_.Id
        $scanId = $null
        $scanType = $null
        if ($eventId -in @(1000, 1001, 1002)) {{
            try {{
                $eventXml = [xml]$_.ToXml()
                $scanIdNode = $eventXml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'Scan ID' }} | Select-Object -First 1
                $scanParametersNode = $eventXml.Event.EventData.Data | Where-Object {{ $_.Name -eq 'Scan Parameters' }} | Select-Object -First 1
                if ($scanIdNode) {{ $scanId = [string]$scanIdNode.InnerText }}
                if ($scanParametersNode) {{
                    $scanParameters = [string]$scanParametersNode.InnerText
                    if ($scanParameters -match '(?i)quick') {{ $scanType = 'quick' }}
                    elseif ($scanParameters -match '(?i)full') {{ $scanType = 'full' }}
                    elseif ($scanParameters) {{ $scanType = 'other' }}
                }}
            }} catch {{ $scanId = $null; $scanType = $null }}
        }}
        [ordered]@{{
            record_id = [long]$_.RecordId
            event_id = $eventId
            timestamp = $_.TimeCreated.ToUniversalTime().ToString('o')
            scan_id = $scanId
            scan_type = $scanType
        }}
    }})
}} catch {{
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {{ throw }}
}}
[ordered]@{{events = $events}} | ConvertTo-Json -Depth 3 -Compress
""".strip()


class DefenderControlError(RuntimeError):
    """A fixed Defender operation could not be performed or launched."""


def _is_windows():
    return os.name == "nt"


def _powershell_path():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if not root:
        return None
    path = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(path) if path.is_file() else None


def _powershell_environment():
    """Pass only operating-system launch variables; never pass sensor or model secrets."""
    allowed = {"path", "systemroot", "windir", "temp", "tmp"}
    return {key: value for key, value in os.environ.items() if key.casefold() in allowed}


def _bool_or_none(value):
    return value if isinstance(value, bool) else None


def get_status():
    if not _is_windows():
        return {
            "supported": False,
            "available": False,
            "reason": "Microsoft Defender status is available in the Windows desktop app.",
        }
    executable = _powershell_path()
    if not executable:
        return {
            "supported": True,
            "available": False,
            "reason": "Windows PowerShell could not be found under the Windows system directory.",
        }
    try:
        result = subprocess.run(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", STATUS_SCRIPT],
            capture_output=True,
            text=True,
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            check=False,
            shell=False,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            env=_powershell_environment(),
        )
        if result.returncode != 0 or len(result.stdout.encode("utf-8", errors="replace")) > MAX_STATUS_BYTES:
            raise DefenderControlError
        raw = json.loads(result.stdout)
        if not isinstance(raw, dict):
            raise DefenderControlError
        state = {
            "supported": True,
            "available": True,
            "reason": None,
            "antivirus_enabled": _bool_or_none(raw.get("antivirus_enabled")),
            "realtime_protection_enabled": _bool_or_none(raw.get("realtime_protection_enabled")),
            "on_access_protection_enabled": _bool_or_none(raw.get("on_access_protection_enabled")),
            "behavior_monitor_enabled": _bool_or_none(raw.get("behavior_monitor_enabled")),
            "ioav_protection_enabled": _bool_or_none(raw.get("ioav_protection_enabled")),
            "running_mode": _short_text(raw.get("running_mode"), 40),
            "signature_age_days": _bounded_int(raw.get("signature_age_days"), 0, 36500),
            "signature_version": _short_text(raw.get("signature_version"), 40),
            "signature_updated_at": _short_text(raw.get("signature_updated_at"), 40),
            "quick_scan_started_at": _short_text(raw.get("quick_scan_started_at"), 40),
            "quick_scan_finished_at": _short_text(raw.get("quick_scan_finished_at"), 40),
            "full_scan_started_at": _short_text(raw.get("full_scan_started_at"), 40),
            "full_scan_finished_at": _short_text(raw.get("full_scan_finished_at"), 40),
        }
        state["protected"] = all(
            state[key] is True
            for key in (
                "antivirus_enabled",
                "realtime_protection_enabled",
                "on_access_protection_enabled",
                "behavior_monitor_enabled",
                "ioav_protection_enabled",
            )
        )
        return state
    except (OSError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError, DefenderControlError):
        return {
            "supported": True,
            "available": False,
            "protected": None,
            "reason": "Could not read Microsoft Defender status. Check Windows Security for the current protection state.",
        }


def get_activity():
    """Read a bounded Defender event summary without returning event messages or threat data."""
    unsupported = {
        "supported": False,
        "available": False,
        "window_days": ACTIVITY_WINDOW_DAYS,
        "events": [],
        "reason": "Defender event activity is available in the Windows desktop app.",
    }
    if not _is_windows():
        return unsupported
    executable = _powershell_path()
    if not executable:
        return {
            **unsupported,
            "supported": True,
            "reason": "Windows PowerShell could not be found under the Windows system directory.",
        }
    try:
        result = subprocess.run(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ACTIVITY_SCRIPT],
            capture_output=True,
            text=True,
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            check=False,
            shell=False,
            close_fds=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            env=_powershell_environment(),
        )
        output_size = len(result.stdout.encode("utf-8", errors="replace"))
        if result.returncode != 0 or output_size > MAX_ACTIVITY_BYTES:
            raise DefenderControlError
        raw = json.loads(result.stdout)
        raw_events = raw.get("events") if isinstance(raw, dict) else None
        if not isinstance(raw_events, list):
            raise DefenderControlError
        events = []
        now = datetime.now(timezone.utc)
        earliest = now - timedelta(days=ACTIVITY_WINDOW_DAYS)
        latest = now + timedelta(minutes=5)
        for item in raw_events[:ACTIVITY_QUERY_LIMIT]:
            if not isinstance(item, dict):
                continue
            event_id = _bounded_int(item.get("event_id"), 0, 100_000)
            record_id = _bounded_int(item.get("record_id"), 0, 2**63 - 1)
            timestamp = _short_text(item.get("timestamp"), 40)
            if event_id not in ACTIVITY_EVENTS or record_id is None or timestamp is None:
                continue
            try:
                observed_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                continue
            if observed_at.tzinfo is None:
                continue
            observed_at = observed_at.astimezone(timezone.utc)
            if observed_at < earliest or observed_at > latest:
                continue
            category, state, summary = ACTIVITY_EVENTS[event_id]
            scan_id = _short_text(item.get("scan_id"), 128) if event_id in {1000, 1001, 1002} else None
            raw_scan_type = item.get("scan_type") if event_id in {1000, 1001, 1002} else None
            scan_type = (
                raw_scan_type
                if isinstance(raw_scan_type, str) and raw_scan_type in {"quick", "full", "other"}
                else None
            )
            events.append(
                {
                    "record_id": record_id,
                    "event_id": event_id,
                    "timestamp": observed_at.isoformat().replace("+00:00", "Z"),
                    "category": category,
                    "state": state,
                    "summary": summary,
                    "scan_ref": hashlib.sha256(scan_id.encode("utf-8")).hexdigest()[:16] if scan_id else None,
                    "scan_type": scan_type,
                }
            )
        events.sort(key=lambda item: item["timestamp"], reverse=True)
        return {
            "supported": True,
            "available": True,
            "window_days": ACTIVITY_WINDOW_DAYS,
            "events": events[:MAX_ACTIVITY_EVENTS],
            "reason": None,
        }
    except (OSError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError, DefenderControlError):
        return {
            "supported": True,
            "available": False,
            "window_days": ACTIVITY_WINDOW_DAYS,
            "events": [],
            "reason": "Could not read Defender activity. Check the Windows Defender Operational log in Event Viewer.",
        }


def _short_text(value, maximum):
    if not isinstance(value, str):
        return None
    cleaned = "".join(character for character in value.strip() if character.isprintable())
    return cleaned[:maximum] or None


def _bounded_int(value, minimum, maximum):
    if isinstance(value, bool):
        return None
    try:
        result = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if minimum <= result <= maximum else None


def _shell_execute(executable, parameters):
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, parameters, None, 0)


def request_action(action):
    """Request one fixed operation through Windows UAC; return when launch is accepted, not when it finishes."""
    if action not in ACTION_SCRIPTS:
        raise ValueError("Unsupported Microsoft Defender action")
    if not _is_windows():
        raise DefenderControlError("Microsoft Defender controls are available only in the Windows desktop app.")
    executable = _powershell_path()
    if not executable:
        raise DefenderControlError("Windows PowerShell could not be found under the Windows system directory.")
    encoded = base64.b64encode(ACTION_SCRIPTS[action].encode("utf-16le")).decode("ascii")
    parameters = f"-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded}"
    try:
        result = _shell_execute(executable, parameters)
    except (OSError, AttributeError):
        raise DefenderControlError("Windows could not open the Microsoft Defender confirmation prompt.") from None
    if not isinstance(result, int) or result <= 32:
        raise DefenderControlError(
            "The Windows elevation request was not started. Confirm the UAC prompt and try again."
        )
    requested_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "status": "requested",
        "action": action,
        "requested_at": requested_at,
        "message": (
            "Windows accepted the fixed Defender request. KingsGuard can match scan events by time and Defender scan "
            "reference when available; a match does not prove this request caused the scan."
        ),
    }

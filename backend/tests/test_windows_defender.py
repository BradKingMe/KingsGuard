import base64
import json
import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from conftest import signin
from fastapi import HTTPException
from starlette.requests import Request

from sentinel import api, windows_defender


def status_payload():
    return {
        "antivirus_enabled": True,
        "realtime_protection_enabled": True,
        "on_access_protection_enabled": True,
        "behavior_monitor_enabled": True,
        "ioav_protection_enabled": True,
        "running_mode": "Normal",
        "signature_age_days": 0,
        "signature_version": "1.2.3.4",
        "signature_updated_at": "2026-11-24T12:00:00Z",
        "quick_scan_started_at": None,
        "quick_scan_finished_at": None,
        "full_scan_started_at": None,
        "full_scan_finished_at": None,
    }


def test_status_uses_fixed_powershell_query_and_returns_only_bounded_fields(monkeypatch):
    captured = {}
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(
        windows_defender, "_powershell_path", lambda: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )

    def run(arguments, **kwargs):
        captured["arguments"] = arguments
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=json.dumps(status_payload()), stderr="")

    monkeypatch.setattr(windows_defender.subprocess, "run", run)
    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", "never-forward-this")
    state = windows_defender.get_status()

    assert state["available"] and state["protected"]
    assert state["signature_version"] == "1.2.3.4"
    assert captured["arguments"][0].endswith("powershell.exe")
    assert captured["arguments"][-1] == windows_defender.STATUS_SCRIPT
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == windows_defender.POWERSHELL_TIMEOUT_SECONDS
    assert "SENTINEL_SENSOR_SECRET" not in captured["kwargs"]["env"]
    assert "Get-MpComputerStatus" in windows_defender.STATUS_SCRIPT


def test_status_fails_closed_for_unsupported_platform_timeout_and_bad_json(monkeypatch):
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: False)
    assert windows_defender.get_status() == {
        "supported": False,
        "available": False,
        "reason": "Microsoft Defender status is available in the Windows desktop app.",
    }

    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(windows_defender, "_powershell_path", lambda: "powershell.exe")
    monkeypatch.setattr(
        windows_defender.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="not json", stderr="private output"),
    )
    unavailable = windows_defender.get_status()
    assert unavailable["available"] is False
    assert "private output" not in unavailable["reason"]


def test_activity_reader_maps_only_bounded_allowlisted_event_fields(monkeypatch):
    captured = {}
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(
        windows_defender, "_powershell_path", lambda: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    raw_events = [
        {
            "record_id": 42,
            "event_id": 1117,
            "timestamp": "2026-11-25T13:00:00Z",
            "message": "secret raw log text",
            "threat_name": "example malware",
            "file_path": "C:\\Users\\private\\file.exe",
        },
        {"record_id": 41, "event_id": 1001, "timestamp": "2026-11-25T12:00:00Z"},
        {"record_id": 40, "event_id": 9999, "timestamp": "2026-11-25T11:00:00Z", "message": "ignored"},
        {"record_id": True, "event_id": 1000, "timestamp": "2026-11-25T10:00:00Z"},
        {"record_id": 39, "event_id": 1000, "timestamp": "2000-01-01T00:00:00Z"},
    ]
    raw_events.extend(
        {"record_id": index + 100, "event_id": 1000, "timestamp": "2026-11-25T09:00:00Z"}
        for index in range(windows_defender.MAX_ACTIVITY_EVENTS + 5)
    )

    def run(arguments, **kwargs):
        captured["arguments"] = arguments
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=json.dumps({"events": raw_events}), stderr="ignored raw error")

    monkeypatch.setattr(windows_defender.subprocess, "run", run)
    monkeypatch.setenv("SENTINEL_SENSOR_SECRET", "never-forward-this")
    activity = windows_defender.get_activity()

    assert activity["available"] and activity["window_days"] == 30
    assert len(activity["events"]) == windows_defender.MAX_ACTIVITY_EVENTS
    assert activity["events"][0]["event_id"] == 1117
    assert activity["events"][0]["state"] == "action_reported"
    assert activity["events"][1]["event_id"] == 1001
    assert all(event["record_id"] != 39 for event in activity["events"])
    assert set(activity["events"][0]) == {
        "record_id",
        "event_id",
        "timestamp",
        "category",
        "state",
        "summary",
        "scan_ref",
        "scan_type",
    }
    assert "message" not in json.dumps(activity)
    assert "threat_name" not in json.dumps(activity)
    assert "file.exe" not in json.dumps(activity)
    assert captured["arguments"][-1] == windows_defender.ACTIVITY_SCRIPT
    assert "Get-WinEvent" in windows_defender.ACTIVITY_SCRIPT
    assert f"AddDays(-{windows_defender.ACTIVITY_WINDOW_DAYS})" in windows_defender.ACTIVITY_SCRIPT
    assert "SENTINEL_SENSOR_SECRET" not in captured["kwargs"]["env"]
    assert captured["kwargs"]["timeout"] == windows_defender.POWERSHELL_TIMEOUT_SECONDS


def test_scan_activity_schema_returns_hashed_reference_and_normalized_type(monkeypatch):
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(windows_defender, "_powershell_path", lambda: "powershell.exe")
    now = datetime.now(timezone.utc)
    started = now - timedelta(minutes=2)
    completed = now - timedelta(minutes=1)
    cancelled_at = now - timedelta(seconds=30)
    raw_events = [
        {
            "record_id": 101,
            "event_id": 1000,
            "timestamp": started.isoformat().replace("+00:00", "Z"),
            "scan_id": "private-defender-scan-id",
            "scan_type": "quick",
        },
        {
            "record_id": 102,
            "event_id": 1001,
            "timestamp": completed.isoformat().replace("+00:00", "Z"),
            "scan_id": "private-defender-scan-id",
            "scan_type": "quick",
        },
        {
            "record_id": 103,
            "event_id": 1002,
            "timestamp": cancelled_at.isoformat().replace("+00:00", "Z"),
            "scan_id": "different-private-id",
            "scan_type": "unexpected raw value",
        },
    ]
    monkeypatch.setattr(
        windows_defender.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=json.dumps({"events": raw_events}), stderr=""),
    )

    activity = windows_defender.get_activity()

    assert activity["available"]
    by_record = {event["record_id"]: event for event in activity["events"]}
    start, complete, cancelled = by_record[101], by_record[102], by_record[103]
    assert start["scan_ref"] == complete["scan_ref"]
    assert len(start["scan_ref"]) == 16
    assert start["scan_ref"] != "private-defender-scan-id"
    assert start["scan_type"] == complete["scan_type"] == "quick"
    assert cancelled["scan_ref"] != "different-private-id"
    assert cancelled["scan_type"] is None
    assert "private-defender-scan-id" not in json.dumps(activity)
    assert "different-private-id" not in json.dumps(activity)


def test_activity_reader_fails_closed_for_unsupported_and_unreadable_logs(monkeypatch):
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: False)
    unsupported = windows_defender.get_activity()
    assert unsupported["supported"] is False and unsupported["events"] == []

    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(windows_defender, "_powershell_path", lambda: "powershell.exe")
    monkeypatch.setattr(
        windows_defender.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1, stdout="", stderr="sensitive log details"),
    )
    unavailable = windows_defender.get_activity()
    assert unavailable["available"] is False and unavailable["events"] == []
    assert "sensitive log details" not in unavailable["reason"]

    monkeypatch.setattr(
        windows_defender.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout='{"events":[]}', stderr=""),
    )
    empty = windows_defender.get_activity()
    assert empty["available"] is True and empty["events"] == []


def test_activity_powershell_parser_does_not_execute_event_query(tmp_path):
    executable = windows_defender._powershell_path()
    if not executable:
        pytest.skip("Windows PowerShell is unavailable")
    activity_path = tmp_path / "defender-activity.ps1"
    activity_path.write_text(windows_defender.ACTIVITY_SCRIPT, encoding="utf-8")
    encoded_path = base64.b64encode(str(activity_path).encode("utf-16le")).decode("ascii")
    parser = rf"""$ErrorActionPreference = 'Stop'
$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded_path}'))
$source = Get-Content -LiteralPath $path -Raw
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ [Console]::Error.WriteLine($_.Message) }}; exit 1 }}
exit 0
"""
    result = subprocess.run(
        [
            executable,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            base64.b64encode(parser.encode("utf-16le")).decode("ascii"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        shell=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("action", "expected_script"),
    [
        ("quick_scan", "Start-MpScan -ScanType QuickScan"),
        ("update_signatures", "Update-MpSignature"),
    ],
)
def test_actions_launch_only_fixed_scripts_via_windows_uac(monkeypatch, action, expected_script):
    calls = []
    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(
        windows_defender, "_powershell_path", lambda: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    monkeypatch.setattr(
        windows_defender, "_shell_execute", lambda executable, parameters: calls.append((executable, parameters)) or 33
    )

    result = windows_defender.request_action(action)
    executable, parameters = calls[0]
    encoded = parameters.split("-EncodedCommand ", 1)[1]
    script = base64.b64decode(encoded).decode("utf-16le")
    assert expected_script == script
    assert "-NoProfile" in parameters and "-NonInteractive" in parameters
    assert executable.endswith("powershell.exe")
    assert result["status"] == "requested"
    requested_at = datetime.fromisoformat(result["requested_at"].replace("Z", "+00:00"))
    assert requested_at.tzinfo is not None
    assert len(result["requested_at"]) <= 40
    assert "does not prove this request caused the scan" in result["message"]


def test_actions_reject_unlisted_operations_and_report_uac_cancel(monkeypatch):
    with pytest.raises(ValueError, match="Unsupported"):
        windows_defender.request_action("run_shell")

    monkeypatch.setattr(windows_defender, "_is_windows", lambda: True)
    monkeypatch.setattr(windows_defender, "_powershell_path", lambda: "powershell.exe")
    monkeypatch.setattr(windows_defender, "_shell_execute", lambda *_args: 31)
    with pytest.raises(windows_defender.DefenderControlError, match="UAC"):
        windows_defender.request_action("quick_scan")


def _request(client_host="127.0.0.1"):
    return Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": "/api/protection/defender",
            "headers": [],
            "client": (client_host, 50000),
            "server": ("127.0.0.1", 43827),
            "query_string": b"",
        }
    )


def test_local_desktop_boundary_rejects_non_desktop_and_non_loopback(monkeypatch, harness):
    _client, _factory, cfg = harness
    desktop_cfg = cfg.model_copy(
        update={
            "desktop_mode": True,
            "desktop_origin": "http://127.0.0.1:43827",
            "desktop_control_token": "x" * 40,
        }
    )
    monkeypatch.setattr(api, "settings", lambda: desktop_cfg)
    with pytest.raises(HTTPException) as remote:
        api.require_local_desktop(_request("192.0.2.10"))
    assert remote.value.status_code == 403
    with pytest.raises(HTTPException) as activity_remote:
        api.defender_protection_activity(_request("192.0.2.10"), user={})
    assert activity_remote.value.status_code == 403
    api.require_local_desktop(_request())

    monkeypatch.setattr(api, "settings", lambda: cfg)
    with pytest.raises(HTTPException) as disabled:
        api.require_local_desktop(_request())
    assert disabled.value.status_code == 404
    with pytest.raises(HTTPException) as activity_disabled:
        api.defender_protection_activity(_request(), user={})
    assert activity_disabled.value.status_code == 404


def test_api_protection_controls_require_admin_and_strict_typed_action(monkeypatch, harness):
    client, _factory, _cfg = harness
    monkeypatch.setattr(api, "require_local_desktop", lambda _request: None)
    monkeypatch.setattr(
        api.windows_defender, "get_status", lambda: {"supported": True, "available": True, "protected": True}
    )
    monkeypatch.setattr(
        api.windows_defender,
        "get_activity",
        lambda: {
            "supported": True,
            "available": True,
            "window_days": 30,
            "reason": None,
            "events": [
                {
                    "record_id": 42,
                    "event_id": 1001,
                    "timestamp": "2026-11-25T12:00:00Z",
                    "category": "scan",
                    "state": "completed",
                    "summary": "Defender scan completed",
                }
            ],
        },
    )
    calls = []
    monkeypatch.setattr(
        api.windows_defender,
        "request_action",
        lambda action: calls.append(action) or {"status": "requested", "action": action, "message": "accepted"},
    )

    assert client.get("/api/protection/defender/activity").status_code == 401
    signin(client, "admin")
    status = client.get("/api/protection/defender")
    assert status.status_code == 200 and status.json()["protected"] is True
    activity = client.get("/api/protection/defender/activity")
    assert activity.status_code == 200
    assert activity.json()["events"][0]["event_id"] == 1001
    assert "message" not in activity.text
    headers = {"X-Sentinel-Request": "1"}
    assert (
        client.post(
            "/api/protection/defender/actions", headers=headers, json={"action": "quick_scan", "script": "whoami"}
        ).status_code
        == 422
    )
    requested = client.post("/api/protection/defender/actions", headers=headers, json={"action": "quick_scan"})
    assert requested.status_code == 202 and requested.json()["status"] == "requested"
    assert calls == ["quick_scan"]

    client.post("/api/auth/logout", headers=headers)
    signin(client, "viewer")
    assert client.get("/api/protection/defender/activity").status_code == 200
    denied = client.post("/api/protection/defender/actions", headers=headers, json={"action": "update_signatures"})
    assert denied.status_code == 403
    assert calls == ["quick_scan"]

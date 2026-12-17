import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from sentinel import windows_firewall

ACTION_ID = "b62f41ab-64e7-4f21-991b-1e4ea19d93bd"
TARGET = "8.8.8.8"


def _mock_windows(monkeypatch, result=33):
    calls = []
    monkeypatch.setattr(windows_firewall, "_is_windows", lambda: True)
    monkeypatch.setattr(
        windows_firewall, "_powershell_path", lambda: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    monkeypatch.setattr(windows_firewall, "_shell_execute", lambda exe, args: calls.append((exe, args)) or result)
    return calls


def _script_from_call(call):
    encoded = call[1].split("-EncodedCommand ", 1)[1]
    return base64.b64decode(encoded).decode("utf-16le")


def _verified_state(action_id=ACTION_ID, target=TARGET):
    return {
        "rules": [
            {
                "name": f"KingsGuard-{action_id}-{direction}",
                "direction": direction.title(),
                "action": "Block",
                "enabled": True,
                "profile": "Any",
                "remote_addresses": [target],
            }
            for direction in ("Inbound", "Outbound")
        ],
        "expiry_task": {
            "state": "Ready",
            "principal": "SYSTEM",
            "action_count": 1,
            "trigger_count": 1,
            "rollback_action_matches": True,
            "expiry_matches": True,
        },
    }


@pytest.mark.parametrize(
    "value",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.10.2",
        "224.0.0.1",
        "203.0.113.7",
        "::1",
        "fc00::1",
        "fe80::1",
    ],
)
def test_public_ip_validator_rejects_private_reserved_and_local_addresses(value):
    with pytest.raises(ValueError):
        windows_firewall.validate_public_ip(value)


@pytest.mark.parametrize("value", ["not-an-ip", "8.8.8.8/32", "8.8.8.8,1.1.1.1", "8.8.8.8;Remove-NetFirewallRule"])
def test_public_ip_validator_accepts_one_literal_address_only(value):
    with pytest.raises(ValueError):
        windows_firewall.validate_public_ip(value)


def test_live_block_uses_fixed_rules_and_scheduled_expiry_with_encoded_target(monkeypatch):
    calls = _mock_windows(monkeypatch)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)

    result = windows_firewall.request_block(ACTION_ID, TARGET, expires_at)

    script = _script_from_call(calls[0])
    assert script.startswith("$ErrorActionPreference = 'Stop'")
    assert "KingsGuard-$actionId-Inbound" in script
    assert "KingsGuard-$actionId-Outbound" in script
    assert "New-NetFirewallRule" in script and "-Action Block" in script
    assert "-Direction Inbound" in script and "-Direction Outbound" in script
    assert "PersistentStore" in script
    assert "Get-ScheduledTask -TaskName $taskName" in script
    assert "$localExpiry = $expiresAt.ToLocalTime()" in script
    assert "New-ScheduledTaskTrigger -Once -At $localExpiry" in script
    assert "[DateTimeOffset]::Parse(" in script and "awaiting Windows approval" in script
    assert "New-ScheduledTaskPrincipal -UserId 'SYSTEM'" in script
    assert "$taskCreated = $false" in script and "$taskCreated = $true" in script
    assert "if ($taskCreated) { Unregister-ScheduledTask" in script
    assert "KingsGuard-Response-$actionId" in script
    assert TARGET not in script
    assert base64.b64encode(TARGET.encode("ascii")).decode("ascii") in script
    assert calls[0][0].endswith("powershell.exe")
    assert "-NoProfile" in calls[0][1] and "-NonInteractive" in calls[0][1]
    assert result["status"] == "requested"
    assert result["adapter"] == "windows_firewall"
    assert result["target"] == TARGET
    assert 1790 <= result["duration_seconds"] <= 1800
    assert result["expires_at"].endswith("Z")
    assert result["rollback_supported"] is True
    assert "cannot confirm policy application" in result["message"]


@pytest.mark.parametrize(
    ("action_id", "target", "expiry"),
    [
        ("not-a-uuid", TARGET, datetime.now(timezone.utc) + timedelta(minutes=30)),
        (ACTION_ID, TARGET, datetime.now(timezone.utc) - timedelta(seconds=1)),
        (ACTION_ID, TARGET, datetime.now(timezone.utc) + timedelta(hours=5)),
        (ACTION_ID, TARGET, datetime.now()),
        (ACTION_ID, "192.168.1.10", datetime.now(timezone.utc) + timedelta(minutes=30)),
    ],
)
def test_live_block_rejects_invalid_identifiers_targets_and_expiry_before_uac(monkeypatch, action_id, target, expiry):
    calls = _mock_windows(monkeypatch)

    with pytest.raises(ValueError):
        windows_firewall.request_block(action_id, target, expiry)

    assert calls == []


def test_rollback_can_remove_only_rules_for_a_valid_action_id(monkeypatch):
    calls = _mock_windows(monkeypatch)

    result = windows_firewall.request_rollback(ACTION_ID)

    script = _script_from_call(calls[0])
    assert f"KingsGuard-{ACTION_ID}-Inbound" in script
    assert f"KingsGuard-{ACTION_ID}-Outbound" in script
    assert f"KingsGuard-Response-{ACTION_ID}" in script
    assert "Remove-NetFirewallRule" in script
    assert "Get-NetFirewallRule" not in script
    assert result["status"] == "requested"
    with pytest.raises(ValueError):
        windows_firewall.request_rollback("../arbitrary")


def test_uac_cancellation_is_reported_and_non_windows_fails_closed(monkeypatch):
    _mock_windows(monkeypatch, result=31)
    with pytest.raises(windows_firewall.FirewallControlError, match="UAC"):
        windows_firewall.request_block(ACTION_ID, TARGET, datetime.now(timezone.utc) + timedelta(minutes=10))

    monkeypatch.setattr(windows_firewall, "_is_windows", lambda: False)
    with pytest.raises(windows_firewall.FirewallControlError, match="Windows desktop"):
        windows_firewall.request_rollback(ACTION_ID)


def test_shell_execute_uses_explicit_unicode_signature_for_uac(monkeypatch):
    class ShellExecute:
        argtypes = None
        restype = None

        def __call__(self, *args):
            self.args = args
            return 33

    shell_execute = ShellExecute()
    monkeypatch.setattr(
        windows_firewall.ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(ShellExecuteW=shell_execute)),
        raising=False,
    )

    assert windows_firewall._shell_execute("powershell.exe", "-EncodedCommand abc") == 33
    assert shell_execute.args == (None, "runas", "powershell.exe", "-EncodedCommand abc", None, 0)
    assert shell_execute.argtypes[1] is windows_firewall.ctypes.c_wchar_p
    assert shell_execute.restype is windows_firewall.ctypes.c_void_p


def test_verification_reads_only_owned_firewall_rules_and_expiry_task(monkeypatch):
    _mock_windows(monkeypatch)
    state = _verified_state()
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(returncode=0, stdout=json.dumps(state), stderr="")

    monkeypatch.setattr(windows_firewall.subprocess, "run", fake_run)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=20)

    result = windows_firewall.verify(ACTION_ID, TARGET, expires_at)

    assert result["state"] == "rules_verified"
    assert result["inbound_rule"] == result["outbound_rule"] == "verified"
    assert result["expiry_task"] == "verified"
    assert "does not prove end-to-end" in result["scope"]
    args, kwargs = calls[0]
    script = base64.b64decode(args[-1]).decode("utf-16le")
    assert "Get-NetFirewallRule -PolicyStore PersistentStore" in script
    assert "Get-NetFirewallAddressFilter" in script
    assert "Get-ScheduledTask -TaskPath '\\'" in script
    assert "Remove-NetFirewallRule" not in script
    assert "New-NetFirewallRule" not in script
    assert "Register-ScheduledTask" not in script
    assert kwargs["timeout"] == 10 and kwargs["check"] is False


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (_verified_state() | {"rules": _verified_state()["rules"][:1]}, "partial"),
        ({"rules": [], "expiry_task": None}, "clear"),
        (
            {
                "rules": _verified_state()["rules"],
                "expiry_task": {
                    "state": "Ready",
                    "principal": "SYSTEM",
                    "action_count": 1,
                    "trigger_count": 1,
                    "rollback_action_matches": True,
                    "expiry_matches": False,
                },
            },
            "partial",
        ),
    ],
)
def test_verification_distinguishes_partial_clear_and_mismatched_expiry(monkeypatch, state, expected):
    _mock_windows(monkeypatch)
    monkeypatch.setattr(
        windows_firewall.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout=json.dumps(state), stderr=""),
    )

    result = windows_firewall.verify(ACTION_ID, TARGET, datetime.now(timezone.utc) - timedelta(minutes=1))

    assert result["state"] == expected


def test_verification_fails_closed_on_bad_output_timeout_and_non_windows(monkeypatch):
    _mock_windows(monkeypatch)
    monkeypatch.setattr(
        windows_firewall.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="not json", stderr=""),
    )
    expiry = datetime.now(timezone.utc) + timedelta(minutes=20)
    with pytest.raises(windows_firewall.FirewallControlError, match="unreadable"):
        windows_firewall.verify(ACTION_ID, TARGET, expiry)

    def timeout(*_args, **_kwargs):
        raise windows_firewall.subprocess.TimeoutExpired("powershell.exe", 10)

    monkeypatch.setattr(windows_firewall.subprocess, "run", timeout)
    with pytest.raises(windows_firewall.FirewallControlError, match="could not be inspected"):
        windows_firewall.verify(ACTION_ID, TARGET, expiry)

    monkeypatch.setattr(windows_firewall, "_is_windows", lambda: False)
    with pytest.raises(windows_firewall.FirewallControlError, match="Windows desktop"):
        windows_firewall.verify(ACTION_ID, TARGET, expiry)


def test_verification_powershell_scripts_parse_without_execution(tmp_path):
    powershell = windows_firewall._powershell_path()
    if not windows_firewall._is_windows() or not powershell:
        pytest.skip("Windows PowerShell is unavailable for the parse-only safety check")

    expiry = datetime.now(timezone.utc) + timedelta(minutes=20)
    sources = [
        windows_firewall._block_script(ACTION_ID, TARGET, expiry),
        windows_firewall._rollback_script(ACTION_ID),
        windows_firewall._verification_script(ACTION_ID, expiry),
    ]
    paths = []
    for index, source in enumerate(sources):
        path = tmp_path / f"firewall-script-{index}.ps1"
        path.write_text(source, encoding="utf-8")
        paths.append(base64.b64encode(str(path).encode("utf-16le")).decode("ascii"))
    path_list = ",".join(f"'{path}'" for path in paths)
    parser = rf"""$ErrorActionPreference = 'Stop'
foreach ($encodedPath in @({path_list})) {{
    $path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encodedPath))
    $source = Get-Content -LiteralPath $path -Raw
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {{
        $errors | ForEach-Object {{ [Console]::Error.WriteLine($_.Message) }}
        exit 1
    }}
}}
exit 0
"""
    result = windows_firewall.subprocess.run(
        [
            powershell,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            windows_firewall._encoded_command(parser),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
        creationflags=getattr(windows_firewall.subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert result.returncode == 0, result.stderr

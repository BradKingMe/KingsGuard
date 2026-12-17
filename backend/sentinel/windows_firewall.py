"""Narrow Windows Firewall response controls with a scheduled expiry."""

import base64
import ctypes
import ipaddress
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

MAX_BLOCK_SECONDS = 14_400


class FirewallControlError(RuntimeError):
    """A fixed Windows Firewall operation could not be requested."""


def validate_public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("Only a single valid public IP address can be blocked") from None
    if not address.is_global or address.is_multicast:
        raise ValueError("Live blocking is limited to globally routable IP addresses")
    return str(address)


def _action_id(value):
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("A valid action identifier is required") from None


def _powershell_path():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if not root:
        return None
    path = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(path) if path.is_file() else None


def _is_windows():
    return os.name == "nt"


def supported():
    return _is_windows() and _powershell_path() is not None


def _shell_execute(executable, parameters):
    shell_execute = ctypes.windll.shell32.ShellExecuteW
    shell_execute.argtypes = (
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_int,
    )
    shell_execute.restype = ctypes.c_void_p
    return shell_execute(None, "runas", executable, parameters, None, 0)


def _encoded_command(script):
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def _utc_timestamp(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("A timezone-aware Firewall action expiry is required")
    expiry = value.astimezone(timezone.utc)
    return expiry.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _utc_expiry(value):
    timestamp = _utc_timestamp(value)
    expiry = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
    if remaining <= 0 or remaining > MAX_BLOCK_SECONDS:
        raise ValueError("Firewall action expiry must be within the next 14400 seconds")
    return timestamp


def _rollback_code(action_id):
    action_id = _action_id(action_id)
    inbound = f"KingsGuard-{action_id}-Inbound"
    outbound = f"KingsGuard-{action_id}-Outbound"
    task_name = f"KingsGuard-Response-{action_id}"
    return (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        f"Remove-NetFirewallRule -Name '{inbound}' -ErrorAction SilentlyContinue; "
        f"Remove-NetFirewallRule -Name '{outbound}' -ErrorAction SilentlyContinue; "
        f"Unregister-ScheduledTask -TaskName '{task_name}' -Confirm:$false -ErrorAction SilentlyContinue"
    )


def _block_script(action_id, address, expires_at):
    address_b64 = base64.b64encode(address.encode("ascii")).decode("ascii")
    expiry = _utc_expiry(expires_at)
    rollback_encoded = _encoded_command(_rollback_code(action_id))
    return rf"""$ErrorActionPreference = 'Stop'
$actionId = '{action_id}'
$ip = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('{address_b64}'))
$expiresAt = [DateTimeOffset]::Parse('{expiry}').UtcDateTime
$inbound = "KingsGuard-$actionId-Inbound"
$outbound = "KingsGuard-$actionId-Outbound"
$taskName = "KingsGuard-Response-$actionId"
$created = [System.Collections.Generic.List[string]]::new()
$taskCreated = $false
try {{
    if ($expiresAt -le [DateTime]::UtcNow.AddSeconds(5)) {{ throw 'Firewall action expired while awaiting Windows approval' }}
    if (Get-NetFirewallRule -Name $inbound -ErrorAction SilentlyContinue) {{ throw 'Action identifier is already in use' }}
    if (Get-NetFirewallRule -Name $outbound -ErrorAction SilentlyContinue) {{ throw 'Action identifier is already in use' }}
    if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {{ throw 'Action identifier is already in use' }}
    New-NetFirewallRule -Name $inbound -DisplayName 'KingsGuard temporary IP block (inbound)' -Group 'KingsGuard response' -Direction Inbound -Action Block -Profile Any -RemoteAddress $ip -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
    $created.Add($inbound)
    New-NetFirewallRule -Name $outbound -DisplayName 'KingsGuard temporary IP block (outbound)' -Group 'KingsGuard response' -Direction Outbound -Action Block -Profile Any -RemoteAddress $ip -PolicyStore PersistentStore -ErrorAction Stop | Out-Null
    $created.Add($outbound)
    $rollbackEncoded = '{rollback_encoded}'
    $powerShell = Join-Path $PSHOME 'powershell.exe'
    $taskAction = New-ScheduledTaskAction -Execute $powerShell -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $rollbackEncoded"
    $localExpiry = $expiresAt.ToLocalTime()
    $taskTrigger = New-ScheduledTaskTrigger -Once -At $localExpiry
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $taskSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $taskAction -Trigger $taskTrigger -Principal $taskPrincipal -Settings $taskSettings -Force -ErrorAction Stop | Out-Null
    $taskCreated = $true
    exit 0
}} catch {{
    foreach ($rule in $created) {{ Remove-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue }}
    if ($taskCreated) {{ Unregister-ScheduledTask -TaskName $taskName -Confirm:`$false -ErrorAction SilentlyContinue }}
    exit 1
}}
""".strip()


def _rollback_script(action_id):
    return _rollback_code(action_id)


def _request_script(script):
    if not _is_windows():
        raise FirewallControlError("Windows Firewall response is available only in the KingsGuard Windows desktop app.")
    executable = _powershell_path()
    if not executable:
        raise FirewallControlError("Windows PowerShell could not be found under the Windows system directory.")
    parameters = f"-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {_encoded_command(script)}"
    try:
        result = _shell_execute(executable, parameters)
    except (OSError, AttributeError):
        raise FirewallControlError("Windows could not open the Firewall approval prompt.") from None
    if not isinstance(result, int) or result <= 32:
        raise FirewallControlError(
            "The Windows elevation request was not started. Confirm the UAC prompt and try again."
        )
    return {
        "status": "requested",
        "message": "Windows accepted the fixed Firewall request. Verify the rule in Windows Defender Firewall; KingsGuard cannot confirm policy application.",
    }


def request_block(action_id, target, expires_at):
    action_id = _action_id(action_id)
    target = validate_public_ip(target)
    expiry = _utc_expiry(expires_at)
    expiry_datetime = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
    seconds = max(1, int((expiry_datetime - datetime.now(timezone.utc)).total_seconds()))
    result = _request_script(_block_script(action_id, target, expiry_datetime))
    return {
        **result,
        "adapter": "windows_firewall",
        "target": target,
        "duration_seconds": seconds,
        "expires_at": expiry,
        "rollback": "A Windows scheduled task is configured to remove both rules at the action expiry; verify it in Task Scheduler.",
        "rollback_supported": True,
    }


def request_rollback(action_id):
    action_id = _action_id(action_id)
    result = _request_script(_rollback_script(action_id))
    return {
        **result,
        "adapter": "windows_firewall",
        "rollback": "Windows accepted the fixed rule-removal request. Verify both rules are absent in Windows Defender Firewall.",
        "rollback_supported": True,
    }


def _verification_script(action_id, expires_at):
    action_id = _action_id(action_id)
    expiry = _utc_timestamp(expires_at)
    action_b64 = base64.b64encode(action_id.encode("ascii")).decode("ascii")
    rollback_encoded = _encoded_command(_rollback_code(action_id))
    return rf"""$ErrorActionPreference = 'Stop'
$actionId = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('{action_b64}'))
$expectedExpiry = [DateTimeOffset]::Parse('{expiry}').UtcDateTime
$inbound = "KingsGuard-$actionId-Inbound"
$outbound = "KingsGuard-$actionId-Outbound"
$taskName = "KingsGuard-Response-$actionId"
$rules = @()
foreach ($name in @($inbound, $outbound)) {{
    $found = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue)
    foreach ($rule in $found) {{
        $addresses = @()
        foreach ($filter in @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -PolicyStore PersistentStore)) {{
            $addresses += @($filter.RemoteAddress | ForEach-Object {{ [string]$_ }})
        }}
        $rules += [PSCustomObject]@{{
            name = [string]$rule.Name
            direction = [string]$rule.Direction
            action = [string]$rule.Action
            enabled = [bool]$rule.Enabled
            profile = [string]$rule.Profile
            remote_addresses = @($addresses)
        }}
    }}
}}
$expiryTask = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
$taskState = $null
if ($expiryTask) {{
    $taskActions = @($expiryTask.Actions)
    $taskTriggers = @($expiryTask.Triggers)
    $actionMatches = $false
    $expiryMatches = $false
    if ($taskActions.Count -eq 1) {{
        $actionMatches = ([string]$taskActions[0].Arguments).Contains('{rollback_encoded}')
    }}
    if ($taskTriggers.Count -eq 1) {{
        try {{
            $triggerUtc = [DateTime]::Parse([string]$taskTriggers[0].StartBoundary).ToUniversalTime()
            $expiryMatches = [Math]::Abs(($triggerUtc - $expectedExpiry).TotalSeconds) -le 10
        }} catch {{ $expiryMatches = $false }}
    }}
    $taskState = [PSCustomObject]@{{
        state = [string]$expiryTask.State
        principal = [string]$expiryTask.Principal.UserId
        action_count = $taskActions.Count
        trigger_count = $taskTriggers.Count
        rollback_action_matches = $actionMatches
        expiry_matches = $expiryMatches
    }}
}}
[PSCustomObject]@{{ rules = @($rules); expiry_task = $taskState }} | ConvertTo-Json -Compress -Depth 6
""".strip()


def _run_readonly(script):
    if not _is_windows():
        raise FirewallControlError(
            "Windows Firewall verification is available only in the KingsGuard Windows desktop app."
        )
    executable = _powershell_path()
    if not executable:
        raise FirewallControlError("Windows PowerShell could not be found under the Windows system directory.")
    try:
        result = subprocess.run(
            [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", _encoded_command(script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        raise FirewallControlError(
            "Windows Firewall state could not be inspected. Retry from the local desktop."
        ) from None
    if result.returncode != 0:
        raise FirewallControlError("Windows Firewall inspection failed. Check local PowerShell and Firewall access.")
    try:
        state = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        raise FirewallControlError("Windows returned an unreadable Firewall inspection result.") from None
    if not isinstance(state, dict) or not isinstance(state.get("rules"), list):
        raise FirewallControlError("Windows returned an incomplete Firewall inspection result.")
    return state


def verify(action_id, target, expires_at):
    action_id = _action_id(action_id)
    target = validate_public_ip(target)
    observed = _run_readonly(_verification_script(action_id, expires_at))
    names = {
        "inbound": (f"KingsGuard-{action_id}-Inbound", "Inbound"),
        "outbound": (f"KingsGuard-{action_id}-Outbound", "Outbound"),
    }
    rule_states = {}
    for label, (expected_name, direction) in names.items():
        matches = [rule for rule in observed["rules"] if isinstance(rule, dict) and rule.get("name") == expected_name]
        if not matches:
            rule_states[label] = "missing"
            continue
        if len(matches) != 1:
            rule_states[label] = "duplicate"
            continue
        rule = matches[0]
        addresses = rule.get("remote_addresses")
        address_set = (
            set(addresses)
            if isinstance(addresses, list) and all(isinstance(value, str) for value in addresses)
            else set()
        )
        enabled = rule.get("enabled") is True or str(rule.get("enabled", "")).lower() in {"true", "yes"}
        exact = (
            str(rule.get("action", "")).lower() == "block"
            and str(rule.get("direction", "")).lower() == direction.lower()
            and enabled
            and str(rule.get("profile", "")).lower() == "any"
            and address_set == {target}
        )
        rule_states[label] = "verified" if exact else "mismatch"

    task = observed.get("expiry_task")
    if task is None:
        task_state = "missing"
    elif not isinstance(task, dict):
        task_state = "mismatch"
    else:
        principal = str(task.get("principal", "")).upper()
        exact_task = (
            task.get("action_count") == 1
            and task.get("trigger_count") == 1
            and task.get("rollback_action_matches") is True
            and task.get("expiry_matches") is True
            and principal in {"SYSTEM", "NT AUTHORITY\\SYSTEM"}
        )
        task_state = "verified" if exact_task else "mismatch"

    if all(value == "verified" for value in rule_states.values()) and task_state == "verified":
        state = "rules_verified"
    elif all(value == "missing" for value in rule_states.values()) and task_state == "missing":
        state = "clear"
    else:
        state = "partial"
    return {
        "state": state,
        "inbound_rule": rule_states["inbound"],
        "outbound_rule": rule_states["outbound"],
        "expiry_task": task_state,
        "scope": "Local Windows rule configuration only; this does not prove end-to-end traffic enforcement.",
    }

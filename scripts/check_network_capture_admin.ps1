$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'run_network_capture_admin.ps1'
$tokens = $null
$errors = $null
[System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_.Message }
    exit 1
}

$source = Get-Content -LiteralPath $scriptPath -Raw
if ($source -notmatch 'Windows\.Forms\.MessageBox' -or
    $source -notmatch 'stop any active local packet capture' -or
    $source -notmatch "'-RestartApiOnly'") {
    throw 'The elevated API launcher must confirm interruption and route the restart through its guarded elevated path.'
}

Write-Output 'NETWORK_RESTART_FLOW_OK'

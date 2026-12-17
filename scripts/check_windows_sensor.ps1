$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$path = Join-Path $PSScriptRoot 'windows_event_reader.ps1'
[System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count) {
    $errors | ForEach-Object { Write-Error $_.Message }
    exit 1
}
$documentation = Get-Content (Join-Path $PSScriptRoot '..\WINDOWS_SENSOR.md') -Raw
$requiredTerms = @('opt-in', 'Security', 'System', 'Sysmon', 'firewall log', 'pfirewall.log', '--include-firewall-log', 'HTTPS', 'command line', 'Ctrl+C', 'Event Log Readers')
foreach ($term in $requiredTerms) {
    if (-not $documentation.Contains($term)) { throw "Windows sensor documentation is missing: $term" }
}
Write-Output 'Windows sensor artifacts passed'

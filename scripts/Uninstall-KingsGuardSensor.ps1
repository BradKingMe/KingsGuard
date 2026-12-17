#requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$PurgeLocalData)

$ErrorActionPreference = 'Stop'
$sourceAgent = Join-Path $PSScriptRoot 'payload\KingsGuardSensor\KingsGuardSensor.exe'
if (-not (Test-Path -LiteralPath $sourceAgent -PathType Leaf)) {
    throw 'The sensor package payload is missing. Re-extract the complete KingsGuard sensor package.'
}
if ($PurgeLocalData) {
    $confirmation = Read-Host 'This permanently removes the local DPAPI-protected key, cursor, and queued telemetry. Type PURGE to continue'
    if ($confirmation -cne 'PURGE') { throw 'Local data purge was not confirmed.' }
}

$agentArguments = @('--remote-sensor-service', '--uninstall')
if ($PurgeLocalData) { $agentArguments += '--purge-local-data' }
& $sourceAgent @agentArguments
if ($LASTEXITCODE -ne 0) { throw "The KingsGuard sensor removal exited with code $LASTEXITCODE." }

$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$installRoot = [IO.Path]::GetFullPath((Join-Path $programFiles 'KingsGuard\RemoteSensor'))
$programFilesRoot = [IO.Path]::GetFullPath($programFiles).TrimEnd('\') + '\'
if (-not $installRoot.StartsWith($programFilesRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Resolved KingsGuard sensor removal path is outside Program Files.'
}
if (Test-Path -LiteralPath $installRoot) {
    $item = Get-Item -LiteralPath $installRoot -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to remove a reparse-point installation directory.' }
    Get-ChildItem -LiteralPath $installRoot -Force -Recurse | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to remove an installation containing a reparse point.' }
    }
    Remove-Item -LiteralPath $installRoot -Recurse -Force
}
if ($PurgeLocalData) {
    Write-Host 'The local service, DPAPI-protected key, event cursor, and encrypted outbox were removed.'
} else {
    Write-Host 'The service and program files were removed. Encrypted local queue and key were retained for possible reinstall.'
}
Write-Host 'Revoke the sensor in KingsGuard separately when retiring this endpoint.'

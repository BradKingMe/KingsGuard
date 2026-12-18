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
$agentOutput = @(& $sourceAgent @agentArguments 2>&1)
$agentExitCode = $LASTEXITCODE
if ($agentExitCode -ne 0) {
    $safeDiagnosticPattern = 'sensor_uninstall_(?:(?:open_scm|open_service|stop_service|delete_service)_(?:winerror_\d{1,5}|stop_timeout|operation_failed)|payload_(?:validate_root|wait_for_agent_exit|inspect_install_tree|remove_install_tree)_[A-Za-z][A-Za-z0-9]{0,63}(?:_hresult_[A-Fa-f0-9]{8})?|failed_[A-Za-z][A-Za-z0-9]{0,63})'
    $safeDiagnostic = $null
    foreach ($outputLine in $agentOutput) {
        $match = [regex]::Match([string]$outputLine, $safeDiagnosticPattern)
        if ($match.Success) {
            $safeDiagnostic = $match.Value
            break
        }
    }
    $diagnosticSuffix = if ($safeDiagnostic) { " ($safeDiagnostic)" } else { '' }
    throw "The KingsGuard sensor removal exited with code $agentExitCode$diagnosticSuffix."
}
Write-Output 'KG_SENSOR_UNINSTALL_SERVICE_REMOVED'

$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$cleanupStage = 'validate_root'
try {
    $installRoot = [IO.Path]::GetFullPath((Join-Path $programFiles 'KingsGuard\RemoteSensor'))
    $programFilesRoot = [IO.Path]::GetFullPath($programFiles).TrimEnd('\') + '\'
    if (-not $installRoot.StartsWith($programFilesRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Resolved KingsGuard sensor removal path is outside Program Files.'
    }
    $cleanupStage = 'wait_for_agent_exit'
    $processRoot = $installRoot.TrimEnd('\') + '\'
    $processDeadline = [DateTime]::UtcNow.AddSeconds(20)
    while ($true) {
        $runningSensorProcesses = @(
            Get-CimInstance -ClassName Win32_Process -Filter "Name = 'KingsGuardSensor.exe'" -ErrorAction Stop |
                Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($processRoot, [StringComparison]::OrdinalIgnoreCase) }
        )
        if ($runningSensorProcesses.Count -eq 0) { break }
        if ([DateTime]::UtcNow -ge $processDeadline) { throw 'KingsGuard sensor process is still using the install directory.' }
        Start-Sleep -Milliseconds 500
    }
    $cleanupStage = 'inspect_install_tree'
    if (Test-Path -LiteralPath $installRoot) {
        $item = Get-Item -LiteralPath $installRoot -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to remove a reparse-point installation directory.' }
        Get-ChildItem -LiteralPath $installRoot -Force -Recurse | ForEach-Object {
            if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Refusing to remove an installation containing a reparse point.' }
        }
        $cleanupStage = 'remove_install_tree'
        $attempt = 0
        while ($true) {
            if (-not (Test-Path -LiteralPath $installRoot)) { break }
            try {
                Remove-Item -LiteralPath $installRoot -Recurse -Force -ErrorAction Stop
                break
            } catch {
                $attempt += 1
                if ($attempt -ge 30) { throw }
                Start-Sleep -Milliseconds 500
            }
        }
    }
} catch {
    $failureType = $_.Exception.GetType().Name
    if ($failureType -notmatch '^[A-Za-z][A-Za-z0-9]{0,63}$') { $failureType = 'UnknownError' }
    $hresultSuffix = ''
    if ($_.Exception -is [System.IO.IOException]) {
        $hresult = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$_.Exception.HResult), 0)
        $hresultSuffix = '_hresult_' + $hresult.ToString('X8')
    }
    throw "sensor_uninstall_payload_${cleanupStage}_${failureType}${hresultSuffix}"
}
Write-Output 'KG_SENSOR_UNINSTALL_FILES_REMOVED'
if ($PurgeLocalData) {
    Write-Host 'The local service, DPAPI-protected key, event cursor, and encrypted outbox were removed.'
} else {
    Write-Host 'The service and program files were removed. Encrypted local queue and key were retained for possible reinstall.'
}
Write-Host 'Revoke the sensor in KingsGuard separately when retiring this endpoint.'

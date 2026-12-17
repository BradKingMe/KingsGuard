#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ApiUrl,
    [string]$SensorId,
    [string]$AssetId,
    [string[]]$Channel,
    [string]$CaBundle,
    [switch]$IncludeFirewallLog,
    [switch]$Reconfigure
)

$ErrorActionPreference = 'Stop'
$agentVersion = '0.1.0'
$programData = [Environment]::GetFolderPath('CommonApplicationData')
$configPath = Join-Path $programData 'KingsGuardRemoteSensor\control\sensor.json'
$agentRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'KingsGuard\RemoteSensor'
$versionRoot = Join-Path $agentRoot "versions\$agentVersion"
$sourcePayload = Join-Path $PSScriptRoot 'payload\KingsGuardSensor'
$sourceAgent = Join-Path $sourcePayload 'KingsGuardSensor.exe'

if (-not (Test-Path -LiteralPath $sourceAgent -PathType Leaf)) {
    throw 'The sensor package payload is missing. Re-extract the complete KingsGuard sensor package.'
}

$configurationExists = Test-Path -LiteralPath $configPath -PathType Leaf
if ($configurationExists -and -not $Reconfigure) {
    if ($ApiUrl -or $SensorId -or $AssetId -or $Channel -or $CaBundle -or $IncludeFirewallLog) {
        throw 'Existing enrollment settings are retained. Use -Reconfigure with a newly issued one-time token to change them.'
    }
} else {
    if ($configurationExists -and $Reconfigure) {
        Write-Host 'Reconfiguration replaces this endpoint sensor credential. Issue a fresh one-time token in the KingsGuard console first.'
    }
    if (-not $ApiUrl) { $ApiUrl = Read-Host 'KingsGuard HTTPS gateway origin (example: https://kingsguard.example.com:8443)' }
    if (-not $SensorId) { $SensorId = Read-Host 'Sensor ID shown in KingsGuard Sensor connectivity' }
    if (-not $AssetId) { $AssetId = Read-Host 'Authorized asset ID shown in KingsGuard inventory' }
    if (-not $Channel -or $Channel.Count -eq 0) {
        $channelText = Read-Host 'Event channels, comma-separated [Security,System]'
        if ([string]::IsNullOrWhiteSpace($channelText)) { $Channel = @('Security', 'System') }
        else { $Channel = @($channelText.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    }
    if ([string]::IsNullOrWhiteSpace($ApiUrl) -or [string]::IsNullOrWhiteSpace($SensorId) -or [string]::IsNullOrWhiteSpace($AssetId)) {
        throw 'Gateway, sensor ID, and authorized asset ID are required.'
    }
    if (-not $Channel -or $Channel.Count -eq 0) { throw 'Choose at least one supported Windows event channel.' }

    $secureToken = Read-Host 'One-time KingsGuard pairing token (input is hidden)' -AsSecureString
    $tokenPointer = [IntPtr]::Zero
    $tokenValue = $null
    try {
        $tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
        $tokenValue = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
        [Environment]::SetEnvironmentVariable('SENTINEL_SENSOR_ENROLLMENT_TOKEN', $tokenValue, 'Process')
    } finally {
        if ($tokenPointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer) }
        $secureToken.Dispose()
        $tokenValue = $null
    }
}

try {
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $resolvedAgentRoot = [IO.Path]::GetFullPath($agentRoot)
    $resolvedProgramFiles = [IO.Path]::GetFullPath($programFiles).TrimEnd('\') + '\'
    if (-not $resolvedAgentRoot.StartsWith($resolvedProgramFiles, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Resolved KingsGuard sensor installation path is outside Program Files.'
    }

    $wasRunning = $false
    $existingService = Get-Service -Name 'KingsGuardRemoteSensor' -ErrorAction SilentlyContinue
    if ($existingService -and $existingService.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        $wasRunning = $true
        Stop-Service -Name 'KingsGuardRemoteSensor' -Force
        $existingService.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
    }
    try {
        [IO.Directory]::CreateDirectory($versionRoot) | Out-Null
        Copy-Item -Path (Join-Path $sourcePayload '*') -Destination $versionRoot -Recurse -Force
        $installedAgent = Join-Path $versionRoot 'KingsGuardSensor.exe'
        if (-not (Test-Path -LiteralPath $installedAgent -PathType Leaf)) {
            throw 'The KingsGuard sensor executable was not installed.'
        }

        $agentArguments = @('--remote-sensor-service', '--install')
        if (-not $configurationExists -or $Reconfigure) {
            $agentArguments += @('--api-url', $ApiUrl, '--sensor-id', $SensorId, '--asset-id', $AssetId)
            foreach ($selectedChannel in $Channel) { $agentArguments += @('--channel', $selectedChannel) }
            if ($IncludeFirewallLog) { $agentArguments += '--include-firewall-log' }
            if ($CaBundle) { $agentArguments += @('--ca-bundle', $CaBundle) }
            if ($Reconfigure) { $agentArguments += '--replace-config' }
        }

        & $installedAgent @agentArguments
        if ($LASTEXITCODE -ne 0) { throw "The KingsGuard sensor installer exited with code $LASTEXITCODE." }
    } catch {
        if ($wasRunning) { Start-Service -Name 'KingsGuardRemoteSensor' -ErrorAction SilentlyContinue }
        throw
    }
    Write-Host 'KingsGuard remote sensor service installed and started.'
    Write-Host "Service: KingsGuardRemoteSensor; package: $agentVersion. The service forwards only the paired asset's approved event sources."
    Write-Host 'Use Windows Services to stop or start collection. Revoke the sensor in KingsGuard separately when retiring this endpoint.'
} finally {
    Remove-Item Env:\SENTINEL_SENSOR_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
}

[CmdletBinding()]
param(
    [string]$InstallerPath,
    [string]$ExpectedVersion,
    [switch]$ParseOnly
)

$ErrorActionPreference = 'Stop'

function Wait-ForCondition {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$Condition,
        [Parameter(Mandatory = $true)][string]$FailureMessage,
        [int]$TimeoutSeconds = 30
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 500
    }
    throw $FailureMessage
}

function Write-LifecycleTrace {
    $tracePath = $env:KG_INSTALLER_LIFECYCLE_TRACE
    if (-not $tracePath) { return }
    $traceDirectory = [IO.Path]::GetDirectoryName($tracePath)
    $tracePrefix = [IO.Path]::GetFileName($tracePath) + '.'
    $traceFiles = @(Get-ChildItem -LiteralPath $traceDirectory -Filter "$tracePrefix*" -File -ErrorAction SilentlyContinue | Sort-Object Name)
    if (-not $traceFiles) { return }
    Write-Output 'KG_WINDOWS_INSTALLER_TRACE_BEGIN'
    foreach ($traceFile in $traceFiles) {
        Get-Content -LiteralPath $traceFile.FullName | ForEach-Object { Write-Output "KG_WINDOWS_INSTALLER_TRACE $($_)" }
    }
    Write-Output 'KG_WINDOWS_INSTALLER_TRACE_END'
}

function Write-LifecycleProcessSnapshot {
    param([Parameter(Mandatory = $true)][int]$RootProcessId)

    try {
        $allProcesses = @(Get-CimInstance -ClassName Win32_Process)
        $knownIds = @($RootProcessId)
        Write-Output "KG_WINDOWS_INSTALLER_PROCESS pid=$RootProcessId parent=unknown name=installer"
        do {
            $added = 0
            foreach ($candidate in $allProcesses) {
                $candidateId = [int]$candidate.ProcessId
                if (($knownIds -contains [int]$candidate.ParentProcessId) -and -not ($knownIds -contains $candidateId)) {
                    $commandLine = ([string]$candidate.CommandLine -replace '[\r\n]+', ' ')
                    if ($commandLine.Length -gt 512) { $commandLine = $commandLine.Substring(0, 512) }
                    $processHandle = Get-Process -Id $candidateId -ErrorAction SilentlyContinue
                    $windowTitle = if ($processHandle) { ([string]$processHandle.MainWindowTitle -replace '[\r\n]+', ' ') } else { '' }
                    Write-Output "KG_WINDOWS_INSTALLER_PROCESS pid=$candidateId parent=$($candidate.ParentProcessId) name=$($candidate.Name) window=$windowTitle args=$commandLine"
                    $knownIds += $candidateId
                    $added++
                }
            }
        } while ($added -gt 0)

        foreach ($candidate in $allProcesses | Where-Object { $_.Name -like 'KingsGuard*' }) {
            Write-Output "KG_WINDOWS_INSTALLER_RELATED_PROCESS pid=$($candidate.ProcessId) parent=$($candidate.ParentProcessId) name=$($candidate.Name)"
        }
    }
    catch {
        Write-Output 'KG_WINDOWS_INSTALLER_PROCESS_SNAPSHOT_UNAVAILABLE'
    }

    try {
        $service = Get-Service -Name 'KingsGuardSensorService' -ErrorAction Stop
        Write-Output "KG_WINDOWS_INSTALLER_SENSOR_SERVICE state=$($service.Status)"
    }
    catch {
        Write-Output 'KG_WINDOWS_INSTALLER_SENSOR_SERVICE state=not-registered'
    }
}

function Invoke-LifecycleProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [Parameter(Mandatory = $true)][string]$Stage,
        [int]$TimeoutSeconds = 300
    )

    Write-Output "${Stage}_STARTED"
    if ($env:KG_INSTALLER_LIFECYCLE_TRACE) {
        $traceDirectory = [IO.Path]::GetDirectoryName($env:KG_INSTALLER_LIFECYCLE_TRACE)
        $tracePrefix = [IO.Path]::GetFileName($env:KG_INSTALLER_LIFECYCLE_TRACE) + '.'
        Get-ChildItem -LiteralPath $traceDirectory -Filter "$tracePrefix*" -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction Stop
        Remove-Item -LiteralPath $env:KG_INSTALLER_LIFECYCLE_TRACE -Force -ErrorAction SilentlyContinue
    }
    $process = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -WindowStyle Hidden
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            Write-LifecycleProcessSnapshot -RootProcessId $process.Id
            Write-LifecycleTrace
            try { $process.Kill() } catch { }
            try { [void]$process.WaitForExit(5000) } catch { }
            throw "$Stage exceeded its $TimeoutSeconds-second limit."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) {
            throw "$Stage exited with code $($process.ExitCode)."
        }
        Write-Output "${Stage}_COMPLETED"
    }
    finally {
        $process.Dispose()
    }
}

function Stop-InstalledDesktop {
    $runningApps = @(Get-Process -Name 'KingsGuard' -ErrorAction SilentlyContinue)
    foreach ($app in $runningApps) {
        try { Stop-Process -Id $app.Id -Force -ErrorAction Stop } catch {
            if (Get-Process -Id $app.Id -ErrorAction SilentlyContinue) { throw }
        }
    }
    Wait-ForCondition -FailureMessage 'The KingsGuard desktop app remained open after it was asked to close.' -Condition {
        return -not [bool](Get-Process -Name 'KingsGuard' -ErrorAction SilentlyContinue)
    }
}

function Write-SensorServiceDiagnostics {
    param([Parameter(Mandatory = $true)][string]$ServiceName)

    try {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
        if ($service) {
            Write-Output "KG_WINDOWS_SENSOR_SERVICE_DIAGNOSTIC state=$($service.State) exit=$($service.ExitCode) serviceExit=$($service.ServiceSpecificExitCode) pid=$($service.ProcessId)"
        }
        else {
            Write-Output 'KG_WINDOWS_SENSOR_SERVICE_DIAGNOSTIC service=not-registered'
        }
    }
    catch {
        Write-Output 'KG_WINDOWS_SENSOR_SERVICE_DIAGNOSTIC query=unavailable'
    }

    $statusPath = Join-Path $env:ProgramData 'KingsGuard\status\sensor-service-status.json'
    if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
        try {
            $status = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
            $serviceError = ([string]$status.error -replace '[\r\n]+', ' ')
            Write-Output "KG_WINDOWS_SENSOR_STATUS collector=$($status.collector_status) error=$serviceError"
        }
        catch {
            Write-Output 'KG_WINDOWS_SENSOR_STATUS status-file=unreadable'
        }
    }
    else {
        Write-Output 'KG_WINDOWS_SENSOR_STATUS status-file=missing'
    }

    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'System'
            ProviderName = 'Service Control Manager'
            StartTime = (Get-Date).AddMinutes(-10)
        } -MaxEvents 30 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match [regex]::Escape($ServiceName) } | Select-Object -First 5)
        foreach ($event in $events) {
            $message = ([string]$event.Message -replace '[\r\n]+', ' ')
            if ($message.Length -gt 500) { $message = $message.Substring(0, 500) }
            Write-Output "KG_WINDOWS_SENSOR_EVENT id=$($event.Id) message=$message"
        }
    }
    catch {
        Write-Output 'KG_WINDOWS_SENSOR_EVENT query=unavailable'
    }
}

function Write-RemainingInstallDiagnostics {
    param([Parameter(Mandatory = $true)][string]$InstallRoot)

    if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) { return }
    try {
        Get-ChildItem -LiteralPath $InstallRoot -Force -Recurse -File -ErrorAction SilentlyContinue |
            Select-Object -First 20 | ForEach-Object {
                $relativePath = $_.FullName.Substring($InstallRoot.Length).TrimStart('\')
                Write-Output "KG_WINDOWS_INSTALLER_REMAINING_FILE path=$relativePath bytes=$($_.Length)"
            }
    }
    catch {
        Write-Output 'KG_WINDOWS_INSTALLER_REMAINING_FILE listing=unavailable'
    }

    try {
        Get-CimInstance -ClassName Win32_Process |
            Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($InstallRoot, [StringComparison]::OrdinalIgnoreCase) } |
            ForEach-Object { Write-Output "KG_WINDOWS_INSTALLER_REMAINING_PROCESS pid=$($_.ProcessId) name=$($_.Name)" }
    }
    catch {
        Write-Output 'KG_WINDOWS_INSTALLER_REMAINING_PROCESS listing=unavailable'
    }
}

function Invoke-LifecycleQualification {
    if ($env:GITHUB_ACTIONS -cne 'true' -or [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or [string]::IsNullOrWhiteSpace($env:GITHUB_WORKSPACE)) {
        throw 'Installer lifecycle qualification is restricted to a disposable GitHub-hosted Actions runner.'
    }
    if (-not $InstallerPath -or -not $ExpectedVersion -or $ExpectedVersion -notmatch '^\d+\.\d+\.\d+$') {
        throw 'Provide the installer path and an exact semantic KingsGuard version.'
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The hosted runner must have administrator rights for the per-machine installer test.'
    }

    $workspace = [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\') + '\'
    $installer = [IO.Path]::GetFullPath($InstallerPath)
    if (-not $installer.StartsWith($workspace, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The installer must be built within this workflow checkout.'
    }
    if ([IO.Path]::GetFileName($installer) -cne "KingsGuard-Setup-$ExpectedVersion-x64.exe") {
        throw 'The installer filename does not match the expected package version.'
    }
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf) -or (Get-Item -LiteralPath $installer).Length -lt 10MB) {
        throw 'The generated Windows installer is missing or unexpectedly small.'
    }
    $signature = Get-AuthenticodeSignature -FilePath $installer
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::NotSigned) {
        throw 'This lifecycle workflow expects its unsigned development artifact; signed releases use the protected release workflow.'
    }

    $installRoot = Join-Path $env:ProgramFiles 'KingsGuard'
    $serviceName = 'KingsGuardSensorService'
    $existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    $uninstallRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $existingInstall = Get-ChildItem -LiteralPath $uninstallRoot -ErrorAction SilentlyContinue |
        ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue } |
        Where-Object { $_.DisplayName -like 'KingsGuard*' } |
        Select-Object -First 1
    if ($existingService -or (Test-Path -LiteralPath $installRoot) -or $existingInstall) {
        throw 'This runner already contains KingsGuard. Refusing to overwrite an existing installation.'
    }

    $installAttempted = $false
    $uninstaller = Join-Path $installRoot 'Uninstall KingsGuard.exe'
    $previousTracePath = $env:KG_INSTALLER_LIFECYCLE_TRACE
    $env:KG_INSTALLER_LIFECYCLE_TRACE = Join-Path $env:RUNNER_TEMP "kingsguard-installer-lifecycle-$PID.log"
    try {
        $installAttempted = $true
        Invoke-LifecycleProcess -FilePath $installer -ArgumentList @('/S') -Stage 'KG_WINDOWS_INSTALLER_FRESH_INSTALL'

        $appPath = Join-Path $installRoot 'KingsGuard.exe'
        $runtimePath = Join-Path $installRoot 'resources\runtime\KingsGuardRuntime.exe'
        if (-not (Test-Path -LiteralPath $appPath -PathType Leaf) -or -not (Test-Path -LiteralPath $runtimePath -PathType Leaf)) {
            throw 'The installed desktop or bundled runtime is missing.'
        }
        if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
            throw 'The installed NSIS uninstaller is missing.'
        }

        Wait-ForCondition -FailureMessage 'The Windows sensor service was not installed.' -Condition {
            return [bool](Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
        }
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
        if (-not $service -or $service.StartMode -ne 'Auto') {
            throw 'The installed sensor service is not configured for automatic startup.'
        }
        if ($service.PathName -notlike "*$runtimePath*--sensor-service*") {
            throw 'The Windows service is not bound to the packaged, fixed KingsGuard runtime entry point.'
        }
        try {
            Wait-ForCondition -FailureMessage 'The installed Windows sensor service did not enter Running state.' -TimeoutSeconds 60 -Condition {
                $current = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
                return $current -and $current.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
            }
        }
        catch {
            Write-SensorServiceDiagnostics -ServiceName $serviceName
            throw
        }

        # The installer launches the UI after a successful install. Close that exact
        # KingsGuard app before exercising NSIS upgrade and uninstall paths so those
        # tests do not wait for a hidden close-app prompt in the silent workflow.
        Stop-InstalledDesktop

        # Exercise electron-builder's in-place update path. The malformed fixture cannot
        # enable collection; it only proves that an existing authorized config is retained.
        $controlPath = Join-Path $env:ProgramData 'KingsGuard\control'
        New-Item -ItemType Directory -Path $controlPath -Force | Out-Null
        $configPath = Join-Path $controlPath 'sensor-service.json'
        $configFixture = '{"qualification_marker":"preserve-on-update"}'
        [IO.File]::WriteAllText($configPath, $configFixture, [Text.UTF8Encoding]::new($false))

        Invoke-LifecycleProcess -FilePath $installer -ArgumentList @('/S') -Stage 'KG_WINDOWS_INSTALLER_IN_PLACE_UPDATE'
        if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            throw 'The in-place installer update removed the existing sensor configuration.'
        }
        if ([IO.File]::ReadAllText($configPath) -ne $configFixture) {
            throw 'The in-place installer update changed the existing sensor configuration.'
        }
        Wait-ForCondition -FailureMessage 'The Windows sensor service did not restart after the in-place update.' -Condition {
            $current = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            return $current -and $current.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
        }

        Stop-InstalledDesktop
        Invoke-LifecycleProcess -FilePath $uninstaller -ArgumentList @('/S') -Stage 'KG_WINDOWS_INSTALLER_UNINSTALL'
        Wait-ForCondition -FailureMessage 'The sensor service remained registered after uninstall.' -Condition {
            return -not [bool](Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
        }
        try {
            Wait-ForCondition -FailureMessage 'The KingsGuard installation directory remains after uninstall.' -TimeoutSeconds 30 -Condition {
                return -not (Test-Path -LiteralPath $installRoot -PathType Container)
            }
        }
        catch {
            Write-RemainingInstallDiagnostics -InstallRoot $installRoot
            throw
        }
        $programData = Join-Path $env:ProgramData 'KingsGuard'
        foreach ($relativePath in @('control\sensor-service.json', 'status\sensor-service-status.json')) {
            if (Test-Path -LiteralPath (Join-Path $programData $relativePath)) {
                throw "Uninstall left active sensor state behind: $relativePath"
            }
        }
        $installAttempted = $false
        Write-Output 'KG_WINDOWS_INSTALLER_LIFECYCLE_OK'
    }
    finally {
        if ($installAttempted -and (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
            try {
                Stop-InstalledDesktop
                Invoke-LifecycleProcess -FilePath $uninstaller -ArgumentList @('/S') -Stage 'KG_WINDOWS_INSTALLER_BEST_EFFORT_CLEANUP' -TimeoutSeconds 180
            }
            catch {
                Write-Warning 'Best-effort runner cleanup could not complete the KingsGuard uninstall.'
            }
        }
        if ($previousTracePath) {
            $env:KG_INSTALLER_LIFECYCLE_TRACE = $previousTracePath
        }
        else {
            Remove-Item Env:KG_INSTALLER_LIFECYCLE_TRACE -ErrorAction SilentlyContinue
        }
    }
}

if ($ParseOnly) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        $parseErrors | ForEach-Object { Write-Error $_.Message }
        exit 1
    }
    Write-Output 'KG_WINDOWS_INSTALLER_LIFECYCLE_PARSE_OK'
    exit 0
}

try {
    Invoke-LifecycleQualification
}
catch {
    Write-Error $_.Exception.Message
    exit 1
}

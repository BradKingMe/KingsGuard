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
    try {
        $installAttempted = $true
        $installProcess = Start-Process -FilePath $installer -ArgumentList @('/S') -PassThru -Wait -WindowStyle Hidden
        if ($installProcess.ExitCode -ne 0) { throw "Silent installer exited with code $($installProcess.ExitCode)." }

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
        Wait-ForCondition -FailureMessage 'The installed Windows sensor service did not enter Running state.' -Condition {
            $current = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
            return $current -and $current.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running
        }

        # Exercise electron-builder's in-place update path. The malformed fixture cannot
        # enable collection; it only proves that an existing authorized config is retained.
        $controlPath = Join-Path $env:ProgramData 'KingsGuard\control'
        New-Item -ItemType Directory -Path $controlPath -Force | Out-Null
        $configPath = Join-Path $controlPath 'sensor-service.json'
        $configFixture = '{"qualification_marker":"preserve-on-update"}'
        [IO.File]::WriteAllText($configPath, $configFixture, [Text.UTF8Encoding]::new($false))

        $updateProcess = Start-Process -FilePath $installer -ArgumentList @('/S') -PassThru -Wait -WindowStyle Hidden
        if ($updateProcess.ExitCode -ne 0) { throw "In-place installer update exited with code $($updateProcess.ExitCode)." }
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

        Get-Process -Name 'KingsGuard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        $removeProcess = Start-Process -FilePath $uninstaller -ArgumentList @('/S') -PassThru -Wait -WindowStyle Hidden
        if ($removeProcess.ExitCode -ne 0) { throw "Silent uninstaller exited with code $($removeProcess.ExitCode)." }
        Wait-ForCondition -FailureMessage 'The sensor service remained registered after uninstall.' -Condition {
            return -not [bool](Get-Service -Name $serviceName -ErrorAction SilentlyContinue)
        }
        if (Test-Path -LiteralPath $installRoot) {
            throw 'The KingsGuard installation directory remains after uninstall.'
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
                Get-Process -Name 'KingsGuard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
                $cleanup = Start-Process -FilePath $uninstaller -ArgumentList @('/S') -PassThru -Wait -WindowStyle Hidden
                if ($cleanup.ExitCode -ne 0) { Write-Warning 'Best-effort runner cleanup uninstaller returned a nonzero exit code.' }
            }
            catch {
                Write-Warning 'Best-effort runner cleanup could not complete the KingsGuard uninstall.'
            }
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

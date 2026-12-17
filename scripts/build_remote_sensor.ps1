#requires -Version 5.1
[CmdletBinding()]
param([switch]$VerifyOnly)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$version = '0.1.0'
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
$pyInstallerExe = Join-Path $projectRoot '.venv\Scripts\pyinstaller.exe'
$backend = Join-Path $projectRoot 'backend'
$entryPoint = Join-Path $backend 'sentinel\remote_sensor_entry.py'
$reader = Join-Path $PSScriptRoot 'windows_event_reader.ps1'
$distRoot = Join-Path $projectRoot 'dist\remote-sensor'
$frozenRoot = Join-Path $distRoot 'KingsGuardSensor'
$stageRoot = Join-Path $distRoot "KingsGuard-Windows-Sensor-$version"
$archive = Join-Path $projectRoot "dist\KingsGuard-Windows-Sensor-$version.zip"
$packageChecker = Join-Path $PSScriptRoot 'check_remote_sensor_package.mjs'

function Assert-InProjectDist([string]$Path) {
    $resolved = [IO.Path]::GetFullPath($Path)
    $dist = [IO.Path]::GetFullPath((Join-Path $projectRoot 'dist')).TrimEnd('\') + '\'
    if (-not $resolved.StartsWith($dist, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Refusing to modify a path outside the project dist directory.'
    }
    return $resolved
}

if (-not $VerifyOnly) {
    if (-not (Test-Path -LiteralPath $pythonExe -PathType Leaf) -or -not (Test-Path -LiteralPath $pyInstallerExe -PathType Leaf)) {
        throw 'Run scripts\setup.ps1 to install the pinned Python build environment first.'
    }
    if (-not (Test-Path -LiteralPath $reader -PathType Leaf)) { throw 'Windows Event Log reader script is missing.' }
    [IO.Directory]::CreateDirectory($distRoot) | Out-Null
    foreach ($target in @($frozenRoot, $stageRoot)) {
        if (Test-Path -LiteralPath $target) {
            $safeTarget = Assert-InProjectDist $target
            Remove-Item -LiteralPath $safeTarget -Recurse -Force
        }
    }
    if (Test-Path -LiteralPath $archive) {
        $safeArchive = Assert-InProjectDist $archive
        Remove-Item -LiteralPath $safeArchive -Force
    }
    $arguments = @(
        '--noconfirm', '--clean', '--onedir', '--console',
        '--name', 'KingsGuardSensor',
        '--distpath', $distRoot,
        '--workpath', (Join-Path $projectRoot '.local\remote-sensor-pyinstaller-work'),
        '--specpath', (Join-Path $projectRoot '.local\remote-sensor-pyinstaller-spec'),
        '--paths', $backend,
        '--add-data', "$reader;scripts",
        '--collect-all', 'httpx',
        '--collect-all', 'certifi',
        '--collect-all', 'pydantic',
        '--collect-all', 'win32com',
        '--hidden-import', 'servicemanager',
        '--hidden-import', 'win32api',
        '--hidden-import', 'win32con',
        '--hidden-import', 'win32crypt',
        '--hidden-import', 'win32security',
        '--hidden-import', 'win32file',
        '--hidden-import', 'win32service',
        '--hidden-import', 'win32serviceutil',
        '--hidden-import', 'pythoncom',
        '--hidden-import', 'pywintypes',
        $entryPoint
    )
    Push-Location $projectRoot
    try {
        & $pyInstallerExe @arguments
        if ($LASTEXITCODE -ne 0) { throw 'Standalone KingsGuard sensor bundling failed.' }
    } finally { Pop-Location }
    if (-not (Test-Path -LiteralPath (Join-Path $frozenRoot 'KingsGuardSensor.exe') -PathType Leaf)) {
        throw 'Standalone KingsGuard sensor executable was not created.'
    }

    [IO.Directory]::CreateDirectory((Join-Path $stageRoot 'payload')) | Out-Null
    Copy-Item -LiteralPath $frozenRoot -Destination (Join-Path $stageRoot 'payload\KingsGuardSensor') -Recurse
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-KingsGuardSensor.ps1') -Destination $stageRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall-KingsGuardSensor.ps1') -Destination $stageRoot
    Copy-Item -LiteralPath (Join-Path $projectRoot 'REMOTE_SENSOR_PACKAGE.md') -Destination (Join-Path $stageRoot 'README.md')
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashLines = Get-ChildItem -LiteralPath $stageRoot -File -Recurse | Sort-Object FullName | ForEach-Object {
            $stream = [IO.File]::OpenRead($_.FullName)
            try { $digest = $sha256.ComputeHash($stream) } finally { $stream.Dispose() }
            $hash = [BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
            $relative = $_.FullName.Substring($stageRoot.Length + 1).Replace('\', '/')
            "$hash *$relative"
        }
    } finally { $sha256.Dispose() }
    Set-Content -LiteralPath (Join-Path $stageRoot 'SHA256SUMS.txt') -Value $hashLines -Encoding ascii
    Compress-Archive -Path (Join-Path $stageRoot '*') -DestinationPath $archive -CompressionLevel Optimal
}

if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'Remote sensor package archive is missing.' }
node $packageChecker
if ($LASTEXITCODE -ne 0) { throw 'Remote sensor package verification failed.' }
$agentExe = Join-Path $frozenRoot 'KingsGuardSensor.exe'
if (Test-Path -LiteralPath $agentExe -PathType Leaf) {
    & $agentExe --version
    if ($LASTEXITCODE -ne 0) { throw 'Standalone remote sensor version smoke check failed.' }
    & $agentExe --remote-sensor-service --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Standalone remote sensor service help smoke check failed.' }
    & $agentExe --windows-sensor --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Standalone Windows collector help smoke check failed.' }
}
Write-Output 'KG_REMOTE_SENSOR_PACKAGE_OK'

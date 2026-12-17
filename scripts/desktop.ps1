$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$frontendDir = Join-Path $projectRoot 'frontend'
$desktopDir = Join-Path $projectRoot 'desktop'
if (-not (Test-Path (Join-Path $projectRoot '.venv\Scripts\python.exe'))) { throw 'Run scripts\setup.ps1 first.' }
if (-not (Test-Path (Join-Path $desktopDir 'node_modules\electron\dist\electron.exe'))) { throw 'Run scripts\setup.ps1 to install the desktop client.' }
Push-Location $frontendDir
try {
    npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw 'The desktop dashboard build failed.' }
} finally { Pop-Location }
Push-Location $desktopDir
try {
    npm.cmd start
    if ($LASTEXITCODE -ne 0) { throw 'KingsGuard desktop client stopped with an error.' }
} finally { Pop-Location }

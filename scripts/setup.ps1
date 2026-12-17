$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
Set-Location $projectRoot
$uvCommand = Get-Command uv -ErrorAction SilentlyContinue
$uvExe = if ($uvCommand) { $uvCommand.Source } else { Join-Path $env:USERPROFILE '.local\bin\uv.exe' }
if (-not (Test-Path $uvExe)) { throw 'Install uv: https://docs.astral.sh/uv/getting-started/installation/' }
if (-not (Test-Path '.venv\Scripts\python.exe')) {
    & $uvExe venv --python 3.12 .venv
    if ($LASTEXITCODE -ne 0) { throw 'Python environment creation failed' }
}
& $uvExe pip install --python .venv\Scripts\python.exe -r backend\requirements.lock.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
& $uvExe pip install --python .venv\Scripts\python.exe --no-deps -e backend
if ($LASTEXITCODE -ne 0) { throw 'Project installation failed' }
& .venv\Scripts\python.exe scripts\init_env.py
Push-Location backend
try {
    & ..\.venv\Scripts\python.exe -m alembic upgrade head
    if ($LASTEXITCODE -ne 0) { throw 'Migration failed' }
    & ..\.venv\Scripts\python.exe -m sentinel.cli init
    if ($LASTEXITCODE -ne 0) { throw 'Initialization failed' }
} finally { Pop-Location }
Push-Location frontend
try {
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { throw 'Frontend installation failed' }
} finally { Pop-Location }
Push-Location desktop
try {
    npm.cmd ci
    if ($LASTEXITCODE -ne 0) { throw 'Desktop client installation failed' }
} finally { Pop-Location }
Write-Output 'Ready. Run .\scripts\desktop.ps1 for the desktop client or .\scripts\dev.ps1 for the browser development profile.'

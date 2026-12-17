$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
$pyInstallerExe = Join-Path $projectRoot '.venv\Scripts\pyinstaller.exe'
$migrationConfig = Join-Path $projectRoot 'backend\alembic.ini'
$migrationDirectory = Join-Path $projectRoot 'backend\migrations'
$eventReader = Join-Path $projectRoot 'scripts\windows_event_reader.ps1'
$entryPoint = Join-Path $projectRoot 'backend\sentinel\desktop_entry.py'
if (-not (Test-Path $pythonExe) -or -not (Test-Path $pyInstallerExe)) {
    throw 'Run scripts\setup.ps1 after refreshing backend\requirements.lock.txt to install the desktop build tools.'
}
$arguments = @(
    '--noconfirm', '--clean', '--onedir', '--console',
    '--name', 'KingsGuardRuntime',
    '--distpath', 'backend\dist',
    '--workpath', '.local\pyinstaller-work',
    '--specpath', '.local\pyinstaller-spec',
    '--paths', 'backend',
    '--add-data', "$migrationConfig;.",
    '--add-data', "$migrationDirectory;migrations",
    '--add-data', "$eventReader;scripts",
    '--collect-submodules', 'sentinel',
    '--collect-all', 'alembic',
    '--collect-all', 'uvicorn',
    '--collect-all', 'sqlalchemy',
    '--collect-all', 'fastapi',
    '--collect-all', 'argon2',
    '--collect-all', 'jwt',
    '--collect-all', 'cryptography',
    '--hidden-import', 'servicemanager',
    '--hidden-import', 'win32api',
    '--hidden-import', 'win32con',
    '--hidden-import', 'win32crypt',
    '--hidden-import', 'win32event',
    '--hidden-import', 'win32security',
    '--hidden-import', 'win32service',
    '--hidden-import', 'win32serviceutil',
    '--hidden-import', 'win32timezone',
    '--hidden-import', 'pythoncom',
    '--hidden-import', 'pywintypes',
    $entryPoint
)
Push-Location $projectRoot
try {
    & $pyInstallerExe @arguments
    if ($LASTEXITCODE -ne 0) { throw 'KingsGuard runtime bundling failed.' }
    $runtime = Join-Path $projectRoot 'backend\dist\KingsGuardRuntime\KingsGuardRuntime.exe'
    if (-not (Test-Path $runtime)) { throw 'The bundled KingsGuard runtime executable was not produced.' }
    Write-Output 'KG_DESKTOP_RUNTIME_BUILD_OK'
} finally { Pop-Location }

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
if ($principal.IsInRole($adminRole)) {
    throw 'Run scripts\dev.ps1 from a standard PowerShell window. Use KingsGuard Network Capture.cmd to elevate only the API.'
}
$projectRoot = Split-Path $PSScriptRoot -Parent
$runtime = Join-Path $projectRoot '.local'
New-Item -ItemType Directory -Force -Path $runtime | Out-Null
$pidFile = Join-Path $runtime 'processes.json'
if (Test-Path $pidFile) {
    $existing = Get-Content $pidFile -Raw | ConvertFrom-Json
    foreach ($entry in $existing) {
        $running = Get-Process -Id $entry.pid -ErrorAction SilentlyContinue
        if ($running) {
            $expectedStart = ([DateTime]$entry.started).ToUniversalTime()
            if ([Math]::Abs(($running.StartTime.ToUniversalTime() - $expectedStart).TotalSeconds) -lt 2) { throw 'KingsGuard is already running. Use scripts\stop.ps1 first.' }
        }
    }
}
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $pythonExe)) { throw 'Run scripts\setup.ps1 first.' }
$api = Start-Process -FilePath $pythonExe -ArgumentList '-m','uvicorn','sentinel.api:app','--host','127.0.0.1','--port','8000' -WorkingDirectory (Join-Path $projectRoot 'backend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtime 'api.log') -RedirectStandardError (Join-Path $runtime 'api-error.log')
$worker = Start-Process -FilePath $pythonExe -ArgumentList '-m','sentinel.worker' -WorkingDirectory (Join-Path $projectRoot 'backend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtime 'worker.log') -RedirectStandardError (Join-Path $runtime 'worker-error.log')
$nodeExe = (Get-Command node).Source
$web = Start-Process -FilePath $nodeExe -ArgumentList 'node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','5173' -WorkingDirectory (Join-Path $projectRoot 'frontend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runtime 'web.log') -RedirectStandardError (Join-Path $runtime 'web-error.log')
$apiElevated = $false
@(
    @{pid=$api.Id; started=$api.StartTime.ToUniversalTime().ToString('o'); role='api'; api_elevated=$apiElevated},
    @{pid=$worker.Id; started=$worker.StartTime.ToUniversalTime().ToString('o'); role='worker'},
    @{pid=$web.Id; started=$web.StartTime.ToUniversalTime().ToString('o'); role='web'}
) | ConvertTo-Json | Set-Content $pidFile
Write-Output 'KingsGuard: http://localhost:5173 | API: http://127.0.0.1:8000/api/health | Logs: .local'

param([switch]$RestartApiOnly)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$runtime = Join-Path $projectRoot '.local'
$pidFile = Join-Path $runtime 'processes.json'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator

function Test-KingsGuardApi {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2
        return $response.StatusCode -eq 200
    } catch {
        return $false
    }
}

function Wait-KingsGuardApi {
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        if (Test-KingsGuardApi) { return }
        Start-Sleep -Milliseconds 500
    }
    throw 'The KingsGuard API did not become healthy. Check .local\api-error.log.'
}

function Read-ProcessEntries {
    if (-not (Test-Path $pidFile)) { return @() }
    $entries = Get-Content $pidFile -Raw | ConvertFrom-Json
    $changed = $false
    foreach ($entry in $entries) {
        if ($entry.PSObject.Properties.Name -contains 'role') { continue }
        $processInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $($entry.pid)" -ErrorAction SilentlyContinue
        if (-not $processInfo -or -not $processInfo.CommandLine) { continue }
        $commandLine = [string]$processInfo.CommandLine
        if ($commandLine -match 'uvicorn\s+sentinel\.api:app') {
            $role = 'api'
        } elseif ($commandLine -match '\-m\s+sentinel\.worker') {
            $role = 'worker'
        } elseif ($commandLine -match 'node_modules[\\/]vite[\\/]bin[\\/]vite\.js') {
            $role = 'web'
        } else {
            continue
        }
        $entry | Add-Member -NotePropertyName role -NotePropertyValue $role
        if ($role -eq 'api') { $entry | Add-Member -NotePropertyName api_elevated -NotePropertyValue $false }
        $changed = $true
    }
    if ($changed) { $entries | ConvertTo-Json | Set-Content -LiteralPath $pidFile }
    return $entries
}

function Open-KingsGuardDashboard {
    Start-Process -FilePath 'http://localhost:5173'
    Write-Output 'KingsGuard is open at http://localhost:5173.'
    Write-Output 'Packet monitoring starts only after you choose Start packet monitoring in the dashboard.'
}

if ($RestartApiOnly) {
    if (-not $principal.IsInRole($adminRole)) { throw 'The packet capture API restart needs the Windows administrator prompt.' }
    $entries = Read-ProcessEntries
    $apiEntry = $entries | Where-Object { $_.role -eq 'api' } | Select-Object -First 1
    if (-not $apiEntry) { throw 'The local KingsGuard process list has no API entry. Start KingsGuard normally first.' }
    $oldApi = Get-Process -Id ([int]$apiEntry.pid) -ErrorAction SilentlyContinue
    if ($oldApi) {
        $expectedStart = ([DateTime]$apiEntry.started).ToUniversalTime()
        if ([Math]::Abs(($oldApi.StartTime.ToUniversalTime() - $expectedStart).TotalSeconds) -ge 2) {
            throw 'Refusing to replace a process whose start time does not match the KingsGuard record.'
        }
        $oldInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $($apiEntry.pid)" -ErrorAction SilentlyContinue
        if (-not $oldInfo -or $oldInfo.CommandLine -notmatch 'uvicorn\s+sentinel\.api:app') {
            throw 'Refusing to replace a process that is not the recorded KingsGuard API.'
        }

        # The Windows Python launcher can own a child interpreter that holds
        # port 8000. Stop only matching API descendants of this verified PID.
        $processSnapshot = @(Get-CimInstance Win32_Process)
        $descendantIds = [System.Collections.Generic.List[int]]::new()
        $frontier = [System.Collections.Generic.List[int]]::new()
        $frontier.Add([int]$oldApi.Id)
        while ($frontier.Count -gt 0) {
            $parentId = $frontier[0]
            $frontier.RemoveAt(0)
            foreach ($child in ($processSnapshot | Where-Object { $_.ParentProcessId -eq $parentId })) {
                if (-not $descendantIds.Contains([int]$child.ProcessId)) {
                    $descendantIds.Add([int]$child.ProcessId)
                    $frontier.Add([int]$child.ProcessId)
                }
            }
        }
        foreach ($descendantId in $descendantIds) {
            $child = $processSnapshot | Where-Object { $_.ProcessId -eq $descendantId } | Select-Object -First 1
            if ($child -and $child.CommandLine -match 'uvicorn\s+sentinel\.api:app') {
                Stop-Process -Id $descendantId -ErrorAction SilentlyContinue
            }
        }
        Stop-Process -Id $oldApi.Id -ErrorAction SilentlyContinue
        Wait-Process -Id $oldApi.Id -Timeout 5 -ErrorAction SilentlyContinue

        $oldApiProcessIds = @($oldApi.Id) + @($descendantIds)
        for ($attempt = 0; $attempt -lt 20; $attempt++) {
            $oldListener = Get-NetTCPConnection -State Listen -LocalPort 8000 -ErrorAction SilentlyContinue |
                Where-Object { $oldApiProcessIds -contains $_.OwningProcess } |
                Select-Object -First 1
            if (-not $oldListener) { break }
            Start-Sleep -Milliseconds 250
        }
        if (Get-NetTCPConnection -State Listen -LocalPort 8000 -ErrorAction SilentlyContinue) {
            throw 'The existing API did not release port 8000; refusing to start a second API process.'
        }
    }

    if (Get-NetTCPConnection -State Listen -LocalPort 8000 -ErrorAction SilentlyContinue) {
        throw 'Port 8000 is still in use; refusing to start a second API process.'
    }

    $pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path $pythonExe)) { throw 'Run scripts\setup.ps1 first.' }
    $apiLog = Join-Path $runtime 'api.log'
    $apiErrorLog = Join-Path $runtime 'api-error.log'
    $newApi = Start-Process -FilePath $pythonExe `
        -ArgumentList @('-m', 'uvicorn', 'sentinel.api:app', '--host', '127.0.0.1', '--port', '8000') `
        -WorkingDirectory (Join-Path $projectRoot 'backend') `
        -WindowStyle Hidden -PassThru -RedirectStandardOutput $apiLog -RedirectStandardError $apiErrorLog
    $apiEntry.pid = $newApi.Id
    $apiEntry.started = $newApi.StartTime.ToUniversalTime().ToString('o')
    if ($apiEntry.PSObject.Properties.Name -contains 'api_elevated') {
        $apiEntry.api_elevated = $true
    } else {
        $apiEntry | Add-Member -NotePropertyName api_elevated -NotePropertyValue $true
    }
    $entries | ConvertTo-Json | Set-Content -LiteralPath $pidFile
    Wait-KingsGuardApi
    Open-KingsGuardDashboard
    exit 0
}

if ($principal.IsInRole($adminRole) -and -not (Test-KingsGuardApi)) {
    throw 'Launch KingsGuard Network Capture.cmd normally (without Run as administrator); it starts the UI and worker at standard privilege, then asks Windows to elevate only the API.'
}

if (-not (Test-KingsGuardApi)) {
    if (Test-Path $pidFile) {
        & (Join-Path $projectRoot 'scripts\stop.ps1')
        for ($attempt = 0; $attempt -lt 60 -and (Test-Path $pidFile); $attempt++) {
            Start-Sleep -Milliseconds 250
        }
        if (Test-Path $pidFile) { throw 'KingsGuard could not stop its previous local services. Check the process list and run scripts\stop.ps1.' }
    }
    & (Join-Path $projectRoot 'scripts\dev.ps1')
    Wait-KingsGuardApi
}

$entries = Read-ProcessEntries
$apiEntry = $entries | Where-Object { $_.role -eq 'api' } | Select-Object -First 1
if (-not $apiEntry) { throw 'KingsGuard is running but its API process is not recorded.' }
if ($apiEntry.api_elevated -eq $true) {
    Add-Type -AssemblyName System.Windows.Forms
    $restartChoice = [System.Windows.Forms.MessageBox]::Show(
        'Restarting the API will stop any active local packet capture and reload KingsGuard code. Continue?',
        'Restart KingsGuard API',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($restartChoice -ne [System.Windows.Forms.DialogResult]::Yes) {
        Open-KingsGuardDashboard
        exit 0
    }

    $quotedScript = '"' + $PSCommandPath + '"'
    if (-not $principal.IsInRole($adminRole)) {
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -WorkingDirectory $projectRoot -ArgumentList @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedScript, '-RestartApiOnly'
        ) | Out-Null
        exit 0
    }

    & $PSCommandPath -RestartApiOnly
    exit $LASTEXITCODE
}

if (-not $principal.IsInRole($adminRole)) {
    $quotedScript = '"' + $PSCommandPath + '"'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -WorkingDirectory $projectRoot -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedScript, '-RestartApiOnly'
    ) | Out-Null
    exit 0
}

throw 'Restart the script without -RestartApiOnly so it can safely record the local services first.'

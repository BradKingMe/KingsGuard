$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$pidFile = Join-Path $projectRoot '.local\processes.json'
if (-not (Test-Path $pidFile)) { Write-Output 'No recorded SENTINEL processes.'; exit 0 }
$entries = Get-Content $pidFile -Raw | ConvertFrom-Json
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
$needsElevation = $entries | Where-Object { $_.role -eq 'api' -and $_.api_elevated -eq $true } | Select-Object -First 1
if ($needsElevation -and -not $principal.IsInRole($adminRole)) {
    $quotedScript = '"' + $PSCommandPath + '"'
    Start-Process -FilePath 'powershell.exe' -Verb RunAs -WorkingDirectory $projectRoot -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $quotedScript
    ) | Out-Null
    exit 0
}
$processSnapshot = @(Get-CimInstance Win32_Process)
foreach ($entry in $entries) {
    $running = Get-Process -Id $entry.pid -ErrorAction SilentlyContinue
    if (-not $running) { continue }

    $expectedStart = ([DateTime]$entry.started).ToUniversalTime()
    if ([Math]::Abs(($running.StartTime.ToUniversalTime() - $expectedStart).TotalSeconds) -ge 2) { continue }

    $rootInfo = $processSnapshot | Where-Object { $_.ProcessId -eq $entry.pid } | Select-Object -First 1
    if (-not $rootInfo -or -not $rootInfo.CommandLine) { continue }

    $knownKingsGuardProcess = [string]$rootInfo.CommandLine -match 'uvicorn\s+sentinel\.api:app' -or
        [string]$rootInfo.CommandLine -match '\-m\s+sentinel\.worker' -or
        [string]$rootInfo.CommandLine -match 'node_modules[\\/]vite[\\/]bin[\\/]vite\.js'
    if (-not $knownKingsGuardProcess) { continue }

    # Windows' python.exe launcher can spawn the real interpreter and exit/linger.
    # Stop only descendants of this verified, recorded KingsGuard process, and
    # only when their command line independently identifies a KingsGuard service.
    $descendantIds = [System.Collections.Generic.List[int]]::new()
    $frontier = [System.Collections.Generic.List[int]]::new()
    $frontier.Add([int]$entry.pid)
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
        if (-not $child -or -not $child.CommandLine) { continue }
        $childCommandLine = [string]$child.CommandLine
        $knownKingsGuardChild = $childCommandLine -match 'uvicorn\s+sentinel\.api:app' -or
            $childCommandLine -match '\-m\s+sentinel\.worker' -or
            $childCommandLine -match 'node_modules[\\/]vite[\\/]bin[\\/]vite\.js'
        if ($knownKingsGuardChild) { Stop-Process -Id $descendantId -ErrorAction SilentlyContinue }
    }
    Stop-Process -Id $running.Id -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath $pidFile
Write-Output 'Stopped the recorded KingsGuard processes.'

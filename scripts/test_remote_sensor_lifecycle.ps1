#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$PackagePath,
    [switch]$ParseOnly
)

$ErrorActionPreference = 'Stop'
$expectedWorkflow = 'Remote Windows sensor lifecycle qualification'

if ($ParseOnly) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        $parseErrors | ForEach-Object { Write-Error $_.Message }
        exit 1
    }
    Write-Output 'KG_REMOTE_SENSOR_LIFECYCLE_PARSE_OK'
    exit 0
}

try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or
        $env:KG_REMOTE_SENSOR_CI -cne '1' -or
        $env:GITHUB_WORKFLOW -cne $expectedWorkflow -or
        [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or
        [string]::IsNullOrWhiteSpace($env:GITHUB_WORKSPACE)) {
        throw 'Lifecycle qualification is restricted to the opted-in hosted Windows Actions runner.'
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Hosted lifecycle runner requires administrator rights.'
    }

    $workspace = [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE).TrimEnd('\') + '\'
    if (-not $PackagePath) {
        throw 'Provide the built remote sensor package path.'
    }
    $resolvedPackage = [IO.Path]::GetFullPath((Join-Path $workspace $PackagePath))
    if (-not $resolvedPackage.StartsWith($workspace, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $resolvedPackage -PathType Leaf)) {
        throw 'The sensor package must be a built file inside the current workflow checkout.'
    }

    $python = Join-Path $workspace '.venv\Scripts\python.exe'
    $qualifier = Join-Path $workspace 'scripts\qualify_remote_sensor_service.py'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf) -or
        -not (Test-Path -LiteralPath $qualifier -PathType Leaf)) {
        throw 'The locked Python runtime or remote sensor qualifier is missing from the checkout.'
    }

    & $python $qualifier --run --package-path $resolvedPackage
    if ($LASTEXITCODE -ne 0) {
        throw 'Hosted remote sensor lifecycle qualification failed.'
    }
}
catch {
    Write-Error $_.Exception.Message
    exit 1
}

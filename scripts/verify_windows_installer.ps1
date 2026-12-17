param(
    [Parameter(Mandatory = $true)][string]$InstallerPath,
    [Parameter(Mandatory = $true)][ValidateSet('Development', 'Required')][string]$Mode,
    [string]$ExpectedPublisher
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) {
    throw 'The KingsGuard installer file does not exist.'
}
$installer = Get-Item -LiteralPath $InstallerPath
if ($installer.Length -lt 10MB) {
    throw 'The KingsGuard installer is unexpectedly small.'
}
$signature = Get-AuthenticodeSignature -FilePath $installer.FullName

if ($Mode -eq 'Required') {
    if ([string]::IsNullOrWhiteSpace($ExpectedPublisher)) {
        throw 'A publisher subject is required when installer signing is mandatory.'
    }
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw 'The installer does not have a valid trusted Authenticode signature.'
    }
    if (-not $signature.SignerCertificate -or $signature.SignerCertificate.Subject -cne $ExpectedPublisher) {
        throw 'The installer signer does not match the configured KingsGuard publisher subject.'
    }
    Write-Output 'KG_WINDOWS_INSTALLER_SIGNATURE_OK'
    return
}

if ($signature.Status -eq [System.Management.Automation.SignatureStatus]::NotSigned) {
    Write-Output 'KG_INSTALLER_UNSIGNED_DEVELOPMENT_BUILD_OK'
    return
}
if ($signature.Status -eq [System.Management.Automation.SignatureStatus]::Valid) {
    if ($ExpectedPublisher -and (-not $signature.SignerCertificate -or $signature.SignerCertificate.Subject -cne $ExpectedPublisher)) {
        throw 'The installer signer does not match the configured KingsGuard publisher subject.'
    }
    Write-Output 'KG_WINDOWS_INSTALLER_SIGNATURE_OK'
    return
}
throw 'The installer has an invalid or untrusted Authenticode signature.'

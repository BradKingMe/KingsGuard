import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

if (process.platform !== 'win32') throw new Error('Windows Authenticode verification tests require Windows PowerShell.')

const root = path.resolve(os.tmpdir())
const folder = fs.mkdtempSync(path.join(root, 'kg-signature-test-'))
const installer = path.join(folder, 'KingsGuard-Setup-test-x64.exe')
const verifier = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'verify_windows_installer.ps1')
const windowsRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
const powershell = path.join(windowsRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
const powershellEnvironment = {...process.env, PSModulePath: path.join(windowsRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'Modules')}
const contained = path.relative(root, folder)
if (!contained || contained.startsWith('..') || path.isAbsolute(contained)) throw new Error('Test artifacts must stay under the system temp folder.')

function run(mode) {
  return spawnSync(
    powershell,
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', verifier, '-InstallerPath', installer, '-Mode', mode, '-ExpectedPublisher', 'CN=KingsGuard Test Publisher'],
    {encoding: 'utf8', windowsHide: true, timeout: 15000, env: powershellEnvironment}
  )
}

try {
  fs.writeFileSync(installer, Buffer.alloc(10 * 1024 * 1024 + 1))
  const signatureProbe = spawnSync(
    powershell,
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', 'Get-AuthenticodeSignature -FilePath "$env:SystemRoot\\System32\\calc.exe" | Select-Object -ExpandProperty Status'],
    {encoding: 'utf8', windowsHide: true, timeout: 15000, env: powershellEnvironment}
  )
  if (signatureProbe.error || signatureProbe.status !== 0 || !signatureProbe.stdout.includes('Valid')) {
    throw new Error(`Windows PowerShell Authenticode support is unavailable: ${signatureProbe.stderr || signatureProbe.stdout || signatureProbe.error?.message || 'no diagnostic output'}`)
  }
  const development = run('Development')
  const developmentOutput = `${development.stdout || ''}${development.stderr || ''}`
  if (development.error || development.status === 0 || !developmentOutput.includes('invalid or untrusted Authenticode signature')) {
    throw new Error('The development verifier did not reject a malformed synthetic signature artifact.')
  }
  const required = run('Required')
  const requiredOutput = `${required.stdout || ''}${required.stderr || ''}`
  if (required.error || required.status === 0 || !requiredOutput.includes('valid trusted Authenticode signature')) {
    throw new Error('The required-signature verifier did not reject the malformed synthetic artifact.')
  }
  console.log('KG_WINDOWS_SIGNING_VERIFY_TESTS_OK')
} finally {
  fs.rmSync(folder, {recursive: true, force: true})
}

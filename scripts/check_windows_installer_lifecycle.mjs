import fs from 'node:fs'
import path from 'node:path'
import {spawnSync} from 'node:child_process'

const workflow = fs.readFileSync('.github/workflows/windows-installer-lifecycle.yml', 'utf8')
const runner = fs.readFileSync('scripts/test_windows_installer_lifecycle.ps1', 'utf8')
const desktopPackage = JSON.parse(fs.readFileSync('desktop/package.json', 'utf8'))
const problems = []

for (const required of [
  "runs-on: windows-latest",
  'npm.cmd run build:win',
  'test_windows_installer_lifecycle.ps1',
  'github.event.repository.default_branch',
  'permissions:',
  'contents: read',
]) {
  if (!workflow.includes(required)) problems.push(`The lifecycle workflow is missing ${required}.`)
}
if (/^\s*pull_request\s*:/m.test(workflow)) {
  problems.push('The privileged install workflow must not run for untrusted pull requests.')
}
if (/secrets\./i.test(workflow)) problems.push('The unsigned lifecycle workflow must not receive repository secrets.')

for (const required of [
  "$env:GITHUB_ACTIONS -cne 'true'",
  '$env:RUNNER_TEMP',
  '$env:GITHUB_WORKSPACE',
  'Refusing to overwrite an existing installation',
  'Get-AuthenticodeSignature',
  'SignatureStatus]::NotSigned',
  "ArgumentList @('/S')",
  'KingsGuardSensorService',
  "StartMode -ne 'Auto'",
  'Uninstall KingsGuard.exe',
  'in-place installer update',
  'sensor-service.json',
  'preserve-on-update',
  'WaitForExit($TimeoutSeconds * 1000)',
  'KG_WINDOWS_INSTALLER_FRESH_INSTALL',
  'KG_WINDOWS_INSTALLER_IN_PLACE_UPDATE',
  'function Stop-InstalledDesktop',
  'function Write-LifecycleProcessSnapshot',
  'function Write-LifecycleTrace',
  'KG_INSTALLER_LIFECYCLE_TRACE',
  'KG_WINDOWS_INSTALLER_UNINSTALL',
  'KG_WINDOWS_INSTALLER_LIFECYCLE_OK',
]) {
  if (!runner.includes(required)) problems.push(`The lifecycle runner is missing ${required}.`)
}
const updateStageIndex = runner.indexOf("Stage 'KG_WINDOWS_INSTALLER_IN_PLACE_UPDATE'")
if (updateStageIndex < 0 || runner.lastIndexOf('Stop-InstalledDesktop', updateStageIndex) < 0) {
  problems.push('The KingsGuard desktop app must be closed before testing the NSIS update path.')
}
if (/Start-Process[^\r\n]*-Wait/i.test(runner)) {
  problems.push('Installer lifecycle process waits must have explicit timeouts.')
}
if (!fs.readFileSync('desktop/installer.nsh', 'utf8').includes('${ifNot} ${isUpdated}')) {
  problems.push('The NSIS uninstaller must preserve sensor configuration during update-mode uninstall.')
}
const installerHooks = fs.readFileSync('desktop/installer.nsh', 'utf8')
if (!installerHooks.includes('ReadEnvStr $R8 "KG_INSTALLER_LIFECYCLE_TRACE"')) {
  problems.push('Installer lifecycle diagnostics must be opt-in through the test-provided trace path.')
}
if (!installerHooks.includes('customUnInit:started')) {
  problems.push('Installer lifecycle diagnostics must show entry into the previous uninstaller initialization path.')
}
if (/Remove-Item\s+(-Recurse|-Force).*(ProgramFiles|ProgramData)/i.test(runner)) {
  problems.push('The lifecycle runner must not recursively delete machine-wide KingsGuard paths.')
}

const systemRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
const powershell = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
const localRefusal = spawnSync(
  powershell,
  [
    '-NoProfile',
    '-File',
    'scripts/test_windows_installer_lifecycle.ps1',
    '-InstallerPath',
    path.resolve(`desktop/dist/KingsGuard-Setup-${desktopPackage.version}-x64.exe`),
    '-ExpectedVersion',
    desktopPackage.version,
  ],
  {
    encoding: 'utf8',
    windowsHide: true,
    env: {...process.env, GITHUB_ACTIONS: 'false', RUNNER_TEMP: '', GITHUB_WORKSPACE: ''},
  },
)
const refusalOutput = `${localRefusal.stdout || ''}\n${localRefusal.stderr || ''}`.replace(/\s+/g, ' ')
if (localRefusal.error || localRefusal.status !== 1 || !refusalOutput.includes('restricted to a disposable GitHub-hosted Actions runner')) {
  problems.push('The installer lifecycle runner must actively refuse execution outside GitHub Actions.')
}

if (problems.length) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log('KG_WINDOWS_INSTALLER_LIFECYCLE_POLICY_OK')

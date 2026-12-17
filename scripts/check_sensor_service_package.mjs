import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const desktop = path.join(root, 'desktop')
const packageJson = JSON.parse(fs.readFileSync(path.join(desktop, 'package.json'), 'utf8'))
const packageLock = JSON.parse(fs.readFileSync(path.join(desktop, 'package-lock.json'), 'utf8'))
const installer = fs.readFileSync(path.join(desktop, packageJson.build.nsis.include), 'utf8')
const entryPoint = fs.readFileSync(path.join(root, 'backend', 'sentinel', 'desktop_entry.py'), 'utf8')
const service = fs.readFileSync(path.join(root, 'backend', 'sentinel', 'windows_sensor_service.py'), 'utf8')
const runtimeBuild = fs.readFileSync(path.join(root, 'scripts', 'build_desktop_runtime.ps1'), 'utf8')
const desktopBuild = fs.readFileSync(path.join(desktop, 'build-win.mjs'), 'utf8')
const signingPolicy = fs.readFileSync(path.join(desktop, 'build-policy.cjs'), 'utf8')
const signatureVerifier = fs.readFileSync(path.join(root, 'scripts', 'verify_windows_installer.ps1'), 'utf8')
const signingWorkflow = fs.readFileSync(path.join(root, '.github', 'workflows', 'windows-signed-release.yml'), 'utf8')

const problems = []
if (!/^\d+\.\d+\.\d+$/.test(packageJson.version) || packageLock.version !== packageJson.version || packageLock.packages?.['']?.version !== packageJson.version) {
  problems.push('The desktop version and npm lockfile must agree on a semantic version.')
}
if (!packageJson.build.files.includes('runtime-recovery.cjs')) {
  problems.push('The desktop package must include the bounded runtime recovery policy.')
}
if (packageJson.build.nsis.perMachine !== true || packageJson.build.nsis.allowElevation !== true) {
  problems.push('The Windows installer must install per-machine with administrator elevation.')
}
if (!installer.includes('!macro customInstall') || !installer.includes('--install-sensor-service')) {
  problems.push('The NSIS installer must install the Windows sensor service.')
}
if (!installer.includes('!macro customInit') || !installer.includes('sensor-service.json.update')) {
  problems.push('The NSIS installer must stage the protected sensor config before removing an older version.')
}
if (!installer.includes('kg_restore_sensor_config') || installer.indexOf('!macro customInstall') > installer.indexOf('--install-sensor-service')) {
  problems.push('The NSIS installer must restore the prior sensor config before starting the updated service.')
}
if (!installer.includes('!macro customUnInstall') || !installer.includes('--uninstall-sensor-service')) {
  problems.push('The NSIS uninstaller must stop and remove the Windows sensor service.')
}
if (!installer.includes('ExpandEnvStrings $R0 "%ProgramData%"') || !installer.includes('$R0\\KingsGuard\\control\\sensor-service.json')) {
  problems.push('The service config must use its documented ProgramData path.')
}
if (!entryPoint.includes('"--sensor-service"') || !entryPoint.includes('"--sensor-service-worker"')) {
  problems.push('The bundled runtime must expose the SCM and smoke-test worker entry points.')
}
for (const required of ['"LocalSystem"', 'shell=False', 'CRYPTPROTECT_LOCAL_MACHINE', 'COLLECTOR_COUNTERS']) {
  if (!service.includes(required)) problems.push(`The fixed Windows service boundary is missing ${required}.`)
}
for (const module of ['win32service', 'win32serviceutil', 'win32security', 'win32crypt']) {
  if (!runtimeBuild.includes(`'--hidden-import', '${module}'`)) {
    problems.push(`The packaged runtime is missing pywin32 module ${module}.`)
  }
}
if (!runtimeBuild.includes("'--add-data', \"$eventReader;scripts\"")) {
  problems.push('The packaged runtime must include the Windows Event Log reader.')
}
if (!desktopBuild.includes('resolveSigningPolicy') || !desktopBuild.includes('--config.win.forceCodeSigning=true')) {
  problems.push('Signed Windows releases must fail closed and force electron-builder Authenticode signing.')
}
if (!signingPolicy.includes('KINGSGUARD_SIGNED_RELEASE') || !signingPolicy.includes('WIN_CSC_KEY_PASSWORD') || !signingPolicy.includes('KINGSGUARD_SIGNING_PUBLISHER')) {
  problems.push('The signed build policy must require a certificate password and expected publisher.')
}
if (!signatureVerifier.includes('SignatureStatus]::Valid') || !signatureVerifier.includes('SignerCertificate.Subject') || !signatureVerifier.includes('KG_INSTALLER_UNSIGNED_DEVELOPMENT_BUILD_OK')) {
  problems.push('The installer verifier must check signed publishers and label unsigned development output.')
}
if (!signingWorkflow.includes('environment: windows-code-signing') || !signingWorkflow.includes('actions/upload-artifact@')) {
  problems.push('The release workflow must use its protected signing environment and upload the verified artifact.')
}

if (problems.length) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log('KG_SENSOR_SERVICE_PACKAGE_OK')

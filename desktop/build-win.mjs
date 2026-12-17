import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import signingPolicyModule from './build-policy.cjs'

const desktopDir = path.dirname(fileURLToPath(import.meta.url))
const projectRoot = path.resolve(desktopDir, '..')
const packageJson = JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'))
const signingPolicy = signingPolicyModule.resolveSigningPolicy(process.env)
const windowsRoot = process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows'
const powershell = path.join(windowsRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
const powershellEnvironment = {...process.env, PSModulePath: path.join(windowsRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'Modules')}

function run(program, args, cwd, shell = false, env = process.env) {
  const result = spawnSync(program, args, {cwd, env, stdio: 'inherit', windowsHide: true, shell})
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(`${program} failed with exit code ${result.status}`)
}

run('npm.cmd', ['run', 'build'], path.join(projectRoot, 'frontend'), true)
run(powershell, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(projectRoot, 'scripts', 'build_desktop_runtime.ps1')], projectRoot, false, powershellEnvironment)
run(process.execPath, [path.join(projectRoot, 'scripts', 'check_sensor_service_package.mjs')], projectRoot)

const runtime = path.join(projectRoot, 'backend', 'dist', 'KingsGuardRuntime', 'KingsGuardRuntime.exe')
const frontend = path.join(projectRoot, 'frontend', 'dist', 'index.html')
if (!fs.existsSync(runtime) || !fs.existsSync(frontend)) throw new Error('Desktop package inputs are incomplete.')
run(process.execPath, [path.join(projectRoot, 'scripts', 'smoke_sensor_service.mjs'), runtime], projectRoot)

const builderArgs = [path.join(desktopDir, 'node_modules', 'electron-builder', 'cli.js'), '--win', 'nsis', '--x64']
if (signingPolicy.required) builderArgs.push('--config.win.forceCodeSigning=true')
run(process.execPath, builderArgs, desktopDir)
const installer = path.join(desktopDir, 'dist', 'KingsGuard-Setup-' + packageJson.version + '-x64.exe')
if (!fs.existsSync(installer) || fs.statSync(installer).size < 10 * 1024 * 1024) {
  throw new Error('Windows installer is missing or unexpectedly small.')
}
const verifyArgs = [
  '-NoProfile',
  '-ExecutionPolicy',
  'Bypass',
  '-File',
  path.join(projectRoot, 'scripts', 'verify_windows_installer.ps1'),
  '-InstallerPath',
  installer,
  '-Mode',
  signingPolicy.required || signingPolicy.certificateConfigured ? 'Required' : 'Development',
]
if (signingPolicy.expectedPublisher) verifyArgs.push('-ExpectedPublisher', signingPolicy.expectedPublisher)
run(powershell, verifyArgs, projectRoot, false, powershellEnvironment)
console.log('KG_DESKTOP_INSTALLER_OK')

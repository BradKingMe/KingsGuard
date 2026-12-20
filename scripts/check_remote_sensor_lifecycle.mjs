import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {execFileSync, spawnSync} from 'node:child_process'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = relative => fs.readFileSync(path.join(root, relative), 'utf8')
const workflow = read('.github/workflows/windows-remote-sensor-lifecycle.yml')
const powershellRunner = read('scripts/test_remote_sensor_lifecycle.ps1')
const uninstaller = read('scripts/Uninstall-KingsGuardSensor.ps1')
const qualifier = read('scripts/qualify_remote_sensor_service.py')
const remoteService = read('backend/sentinel/remote_sensor_service.py')
const packageDocs = read('REMOTE_SENSOR_PACKAGE.md')
const deploymentDocs = read('DEPLOYMENT.md')
const roadmapDocs = read('ROADMAP.md')
const securityDocs = read('SECURITY.md')
const threatDocs = read('THREAT_MODEL.md')
const args = new Set(process.argv.slice(2))
const problems = []

function requireText(text, required, label) {
  for (const value of required) {
    if (!text.includes(value)) problems.push(label + ' is missing ' + value + '.')
  }
}

requireText(workflow, [
  'name: Remote Windows sensor lifecycle qualification',
  'workflow_dispatch:',
  'push:',
  "if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
  'runs-on: windows-latest',
  'timeout-minutes:',
  'permissions:',
  'contents: read',
  'persist-credentials: false',
  'KG_REMOTE_SENSOR_CI: 1',
  "python-version: '3.12'",
  "node-version: '22'",
  "Join-Path $PWD '.venv\\Scripts\\python.exe'",
  '& $python -m pip install',
  'scripts\\build_remote_sensor.ps1',
  'test_remote_sensor_lifecycle.ps1',
], 'Remote sensor lifecycle workflow')
if (/^\s*pull_request\s*:/m.test(workflow)) {
  problems.push('The privileged remote sensor lifecycle workflow must not run for pull requests.')
}
if (/secrets\./i.test(workflow)) problems.push('Remote sensor lifecycle qualification must not receive repository secrets.')
for (const match of workflow.matchAll(/^\s*uses:\s*([^\s]+)$/gm)) {
  if (!/@[a-f0-9]{40}$/i.test(match[1])) {
    problems.push('Workflow action is not pinned to a full commit SHA: ' + match[1] + '.')
  }
}

requireText(powershellRunner, [
  "$env:GITHUB_ACTIONS -cne 'true'",
  "$env:KG_REMOTE_SENSOR_CI -cne '1'",
  '$env:GITHUB_WORKFLOW -cne $expectedWorkflow',
  '$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)',
  'KG_REMOTE_SENSOR_LIFECYCLE_PARSE_OK',
], 'PowerShell lifecycle runner')
requireText(uninstaller, [
  '$agentOutput = @(& $sourceAgent @agentArguments 2>&1)',
  '$safeDiagnosticPattern =',
  'KG_SENSOR_UNINSTALL_SERVICE_REMOVED',
  'KG_SENSOR_UNINSTALL_FILES_REMOVED',
], 'Remote sensor uninstaller diagnostics')
if (/--token(?:\s|['"])/i.test(powershellRunner)) {
  problems.push('The lifecycle runner must not pass a pairing token as a command-line argument.')
}

requireText(qualifier, [
  '127.0.0.1',
  'SENTINEL_SENSOR_ENROLLMENT_TOKEN',
  'hmac.compare_digest',
  'X-Sensor-Nonce',
  'KingsGuardRemoteSensor',
  'ProgramFiles',
  'SERVICE_STOPPED',
  'Same-version remote sensor package update',
  'Remote sensor uninstall with default data retention',
  'Reinstall from retained sensor configuration',
  'KG_REMOTE_SENSOR_GATEWAY_OK',
  'KG_REMOTE_SENSOR_LIFECYCLE_OK',
], 'Remote sensor lifecycle qualifier')
requireText(remoteService, [
  'ReportServiceStatus(win32service.SERVICE_STOP_PENDING)',
  'self.stop_event.set()',
], 'Remote Windows service shutdown')
if (/ReportServiceStatus\(1\)/.test(remoteService)) {
  problems.push('The remote Windows service must not report stopped before collector cleanup completes.')
}
if (/print\([^)]*(event|telemetry|sensor_secret|enrollment_token)/i.test(qualifier)) {
  problems.push('The loopback test gateway must not print telemetry or credential material.')
}

if (args.has('--docs-only')) {
  requireText(packageDocs, [
    'Hosted Windows Actions lifecycle qualification',
    'loopback-only HTTPS test gateway',
    'service lifecycle passed once on a disposable hosted Windows runner',
  ], 'Remote sensor package guide')
  requireText(deploymentDocs, [
    'windows-remote-sensor-lifecycle.yml',
    'no production credentials',
  ], 'Deployment guide')
  requireText(roadmapDocs, [
    'standalone remote Event Log sensor lifecycle passed one hosted Windows qualification',
    'separate desktop installer lifecycle test was cancelled at its 90-minute job limit',
  ], 'Roadmap')
  requireText(securityDocs, [
    'Remote sensor lifecycle qualification',
    'loopback-only',
  ], 'Security guide')
  requireText(threatDocs, [
    'lifecycle test gateway',
    'hosted Windows runner',
  ], 'Threat model')
}

if (args.has('--quality-only')) {
  const python = path.join(root, '.venv', 'Scripts', 'python.exe')
  const ruff = path.join(root, '.venv', 'Scripts', 'ruff.exe')
  const powershell = path.join(process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  const gateLint = path.join(process.env.USERPROFILE || '', '.codex', 'skills', 'unlazy', 'scripts', 'gate-lint.mjs')
  const checks = [
    ['Backend Ruff', ruff, ['check', 'sentinel', 'tests', 'migrations'], path.join(root, 'backend')],
    ['Backend tests', python, ['-m', 'pytest', '-q'], path.join(root, 'backend')],
    ['Loopback gateway self-test', python, [path.join(root, 'scripts', 'qualify_remote_sensor_service.py'), '--self-test'], root],
    ['Lifecycle policy and parse checks', 'node', [path.join(root, 'scripts', 'check_remote_sensor_lifecycle.mjs'), '--self-check'], root],
    ['Frontend build', process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm.cmd run build'], path.join(root, 'frontend')],
    ['Frontend E2E', process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', 'npm.cmd run test:e2e'], path.join(root, 'frontend')],
    ['Remote package verification', powershell, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(root, 'scripts', 'build_remote_sensor.ps1'), '-VerifyOnly'], root],
    ['Lifecycle gate lint', 'node', [gateLint, path.join(root, '.unlazy', 'company-readiness', 'GATES-remote-sensor-lifecycle.md')], root],
    ['Remote sensor package gate lint', 'node', [gateLint, path.join(root, '.unlazy', 'company-readiness', 'GATES-remote-sensor-install.md')], root],
  ]
  for (const [label, executable, commandArgs, cwd] of checks) {
    try {
      execFileSync(executable, commandArgs, {cwd, encoding: 'utf8', stdio: 'pipe'})
    } catch (error) {
      throw new Error(label + ' failed.', {cause: error})
    }
  }
}

if (args.has('--self-check') || (!args.has('--docs-only') && !args.has('--quality-only'))) {
  const python = path.join(root, '.venv', 'Scripts', 'python.exe')
  const refusal = spawnSync(
    python,
    [
      path.join(root, 'scripts', 'qualify_remote_sensor_service.py'),
      '--run',
      '--package-path',
      path.join(root, 'dist', 'KingsGuard-Windows-Sensor-0.1.0.zip'),
    ],
    {
      cwd: root,
      encoding: 'utf8',
      windowsHide: true,
      env: {
        ...process.env,
        GITHUB_ACTIONS: 'false',
        KG_REMOTE_SENSOR_CI: '1',
        GITHUB_WORKFLOW: 'Remote Windows sensor lifecycle qualification',
        RUNNER_TEMP: '',
        GITHUB_WORKSPACE: '',
      },
    },
  )
  const refusalOutput = (String(refusal.stdout || '') + '\n' + String(refusal.stderr || '')).replace(/\s+/g, ' ')
  if (
    refusal.error ||
    refusal.status !== 1 ||
    !refusalOutput.includes('restricted to the opted-in hosted Windows Actions runner')
  ) {
    problems.push('The Python lifecycle qualifier must actively refuse execution outside the hosted runner.')
  }
  const powershell = path.join(process.env.SystemRoot || process.env.WINDIR || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  const wrapperRefusal = spawnSync(
    powershell,
    ['-NoProfile', '-File', path.join(root, 'scripts', 'test_remote_sensor_lifecycle.ps1'), '-PackagePath', 'dist\\KingsGuard-Windows-Sensor-0.1.0.zip'],
    {
      cwd: root,
      encoding: 'utf8',
      windowsHide: true,
      env: {
        ...process.env,
        GITHUB_ACTIONS: 'false',
        KG_REMOTE_SENSOR_CI: '1',
        GITHUB_WORKFLOW: 'Remote Windows sensor lifecycle qualification',
        RUNNER_TEMP: process.env.TEMP || '',
        GITHUB_WORKSPACE: root,
      },
    },
  )
  const wrapperOutput = (String(wrapperRefusal.stdout || '') + '\n' + String(wrapperRefusal.stderr || '')).replace(/\s+/g, ' ')
  if (
    wrapperRefusal.error ||
    wrapperRefusal.status !== 1 ||
    !wrapperOutput.includes('restricted to the opted-in hosted Windows Actions runner')
  ) {
    problems.push('The PowerShell lifecycle wrapper must refuse execution before attempting any local service operation.')
  }
  const parse = spawnSync(
    powershell,
    ['-NoProfile', '-File', path.join(root, 'scripts', 'test_remote_sensor_lifecycle.ps1'), '-ParseOnly'],
    {cwd: root, encoding: 'utf8', windowsHide: true},
  )
  if (parse.error || parse.status !== 0 || !String(parse.stdout || '').includes('KG_REMOTE_SENSOR_LIFECYCLE_PARSE_OK')) {
    problems.push('The PowerShell lifecycle runner must parse without installing a service.')
  }
}

if (problems.length) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log(args.has('--docs-only') ? 'Remote sensor lifecycle documentation is consistent.' : 'Remote sensor lifecycle policy checks passed.')
if (args.has('--self-check')) console.log('KG_REMOTE_SENSOR_LIFECYCLE_POLICY_OK')

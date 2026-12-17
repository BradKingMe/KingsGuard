import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {execFileSync} from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = name => fs.readFileSync(path.join(root, name), 'utf8')
const installer = read('scripts/Install-KingsGuardSensor.ps1')
const uninstaller = read('scripts/Uninstall-KingsGuardSensor.ps1')
const service = read('backend/sentinel/remote_sensor_service.py')
const dpapi = read('backend/sentinel/windows_sensor_service.py')
const agent = read('backend/sentinel/windows_sensor.py')
const docs = {
  sensor: read('WINDOWS_SENSOR.md'),
  package: read('REMOTE_SENSOR_PACKAGE.md'),
  deployment: read('DEPLOYMENT.md'),
  security: read('SECURITY.md'),
  threat: read('THREAT_MODEL.md'),
  readme: read('README.md'),
  roadmap: read('ROADMAP.md'),
}
const args = new Set(process.argv.slice(2))
const failures = []
const assertContains = (text, term, description) => {
  if (!text.includes(term)) failures.push(description || ('Missing required package boundary: ' + term))
}

assertContains(installer, '#requires -RunAsAdministrator', 'Remote sensor install must require an elevated administrator.')
assertContains(installer, "Read-Host 'One-time KingsGuard pairing token (input is hidden)' -AsSecureString", 'Pairing token prompt must be hidden.')
assertContains(installer, "SetEnvironmentVariable('SENTINEL_SENSOR_ENROLLMENT_TOKEN'", 'Pairing token must be transferred via process environment.')
assertContains(installer, 'ZeroFreeBSTR($tokenPointer)', 'Temporary token BSTR must be cleared.')
assertContains(installer, 'Remove-Item Env:\\SENTINEL_SENSOR_ENROLLMENT_TOKEN', 'Pairing token environment value must be removed.')
assertContains(installer, 'KingsGuardRemoteSensor', 'Installer must install the dedicated remote service.')
assertContains(installer, '-Reconfigure', 'Re-pairing must be an explicit installer operation.')
assertContains(uninstaller, '#requires -RunAsAdministrator', 'Sensor removal must require administrator rights.')
assertContains(uninstaller, 'if ($PurgeLocalData)', 'Local queue and credential purge must be explicit.')
assertContains(uninstaller, "Read-Host 'This permanently removes", 'Local data purge must include a confirmation.')
assertContains(service, '"LocalSystem"', 'Service identity must be documented and explicit.')
assertContains(service, 'shell=False', 'Collector launch must not use a shell.')
assertContains(service, 'SENTINEL_SENSOR_SECRET', 'Secret must be delivered to the collector only through process environment.')
assertContains(dpapi, 'CRYPTPROTECT_LOCAL_MACHINE', 'Service credential must use machine DPAPI.')
assertContains(service, 'SERVICE_CONFIG_FAILURE_ACTIONS', 'Service recovery must be configured.')
assertContains(service, 'collector_command', 'Service must use a fixed collector command builder.')
assert.doesNotMatch(agent, /add_argument\([^\n]*enrollment-token/i, 'Pairing token must not be a command-line option.')
assert.doesNotMatch(installer, /--token(?:\s|['"])/i, 'Installer must not pass a pairing token as an argument.')
assert.doesNotMatch(service, /shell\s*=\s*True|Popen\([^)]*shell\s*=\s*True/s, 'Remote collector service must not invoke a shell.')

if (args.has('--scripts-only')) {
  if (failures.length) throw new Error(failures.join('\n'))
  console.log('Remote sensor installer and credential boundaries are consistent.')
  process.exit(0)
}

if (args.has('--docs-only')) {
  const requirements = [
    ['sensor', 'KingsGuardRemoteSensor'],
    ['sensor', 'machine DPAPI'],
    ['sensor', 'LocalSystem'],
    ['package', 'Uninstall-KingsGuardSensor.ps1'],
    ['package', 'unsigned development pilot'],
    ['package', 'one-time token prompt is hidden'],
    ['deployment', 'KingsGuardRemoteSensor'],
    ['security', 'Remote Windows sensor service'],
    ['threat', 'remote sensor service'],
    ['readme', 'KingsGuard-Windows-Sensor-0.1.0.zip'],
    ['roadmap', 'standalone remote Event Log sensor package'],
  ]
  for (const [file, term] of requirements) assertContains(docs[file], term, file + ' must document ' + term + '.')
  if (/does not yet install or supervise remote Windows services/i.test(docs.sensor)) {
    failures.push('Windows sensor guide contains the obsolete statement that remote services are not installed.')
  }
  if (failures.length) throw new Error(failures.join('\n'))
  console.log('Remote sensor installation documentation is consistent.')
  process.exit(0)
}

if (args.has('--quality-only')) {
  const checks = [
    ['backend Ruff', path.join(root, '.venv', 'Scripts', 'ruff.exe'), ['check', 'sentinel', 'tests', 'migrations'], path.join(root, 'backend')],
    ['frontend bundle', process.platform === 'win32' ? (process.env.ComSpec || 'cmd.exe') : 'npm', process.platform === 'win32' ? ['/d', '/s', '/c', 'npm.cmd run build'] : ['run', 'build'], path.join(root, 'frontend')],
    ['gate lint', 'node', [path.join(process.env.USERPROFILE || '', '.codex', 'skills', 'unlazy', 'scripts', 'gate-lint.mjs'), path.join(root, '.unlazy', 'company-readiness', 'GATES-remote-sensor-install.md')], root],
  ]
  for (const [label, command, commandArgs, cwd] of checks) {
    const result = execFileSync(command, commandArgs, {cwd, encoding: 'utf8', stdio: 'pipe'})
    if (!result.includes('LINT OK') && label === 'gate lint') throw new Error('Acceptance gate lint did not pass.')
  }
  if (failures.length) throw new Error(failures.join('\n'))
  console.log('Remote sensor quality checks passed.')
  process.exit(0)
}

const version = '0.1.0'
const stageRoot = path.join(root, 'dist', 'remote-sensor', 'KingsGuard-Windows-Sensor-' + version)
const archive = path.join(root, 'dist', 'KingsGuard-Windows-Sensor-' + version + '.zip')
const manifestPath = path.join(stageRoot, 'SHA256SUMS.txt')
assert.ok(fs.existsSync(manifestPath), 'Sensor package SHA256SUMS.txt is missing.')
assert.ok(fs.existsSync(archive) && fs.statSync(archive).size > 5 * 1024 * 1024, 'Sensor package archive is missing or unexpectedly small.')
const manifest = fs.readFileSync(manifestPath, 'utf8').trim().split(/\r?\n/)
const listed = new Set()
for (const line of manifest) {
  const match = /^([a-f0-9]{64}) \*(.+)$/.exec(line)
  assert.ok(match, 'Malformed package checksum line: ' + line)
  const expected = match[1]
  const relative = match[2]
  const target = path.resolve(stageRoot, relative)
  assert.ok(target.startsWith(stageRoot + path.sep), 'Package manifest path escapes its staging directory: ' + relative)
  assert.ok(fs.existsSync(target) && fs.statSync(target).isFile(), 'Package manifest file is missing: ' + relative)
  const actual = createHash('sha256').update(fs.readFileSync(target)).digest('hex')
  assert.equal(actual, expected, 'Package checksum mismatch: ' + relative)
  listed.add(relative.replaceAll('\\', '/'))
}
for (const relative of ['Install-KingsGuardSensor.ps1', 'Uninstall-KingsGuardSensor.ps1', 'README.md', 'payload/KingsGuardSensor/KingsGuardSensor.exe']) {
  assert.ok(listed.has(relative), 'Required sensor package file is missing: ' + relative)
}
const escapedArchive = archive.replaceAll("'", "''")
const listCommand = "Add-Type -AssemblyName System.IO.Compression.FileSystem; $zip=[IO.Compression.ZipFile]::OpenRead('" + escapedArchive + "'); try { $zip.Entries | ForEach-Object { $_.FullName } } finally { $zip.Dispose() }"
const entries = execFileSync('powershell.exe', ['-NoProfile', '-Command', listCommand], {encoding: 'utf8'})
for (const required of ['Install-KingsGuardSensor.ps1', 'Uninstall-KingsGuardSensor.ps1', 'README.md', 'SHA256SUMS.txt', 'payload/KingsGuardSensor/KingsGuardSensor.exe']) {
  assert.ok(entries.split(/\r?\n/).some(entry => entry.trim().replaceAll('\\', '/') === required), 'Archive is missing ' + required)
}
if (failures.length) throw new Error(failures.join('\n'))
console.log('Verified standalone sensor package: ' + path.relative(root, archive))

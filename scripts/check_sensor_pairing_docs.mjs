import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'

const root = new URL('../', import.meta.url)
const read = path => readFile(new URL(path, root), 'utf8')
const [api, agent, ui, sensorDocs, deployment, security, threatModel, readme, packageJson] = await Promise.all([
  read('backend/sentinel/api.py'),
  read('backend/sentinel/windows_sensor.py'),
  read('frontend/src/main.tsx'),
  read('WINDOWS_SENSOR.md'),
  read('DEPLOYMENT.md'),
  read('SECURITY.md'),
  read('THREAT_MODEL.md'),
  read('README.md'),
  read('desktop/package.json'),
])

for (const [label, content, terms] of [
  ['API', api, ['sensor_pairing_token', 'sensor_pairing_exchange', 'SENSOR_PAIRING_TOKEN_MINUTES = 20', 'require_remote_sensor_asset', 'invalidate_sensor_pairing_tokens']],
  ['agent', agent, ['SENTINEL_SENSOR_ENROLLMENT_TOKEN', 'protect_sensor_credential', 'load_sensor_credential', 'reader_environment']],
  ['GUI', ui, ['Pair remote endpoint', 'Generate pairing token for', 'One-time sensor pairing token']],
  ['sensor guide', sensorDocs, ['expires after 20 minutes', 'one-asset sensor', 'SENTINEL_SENSOR_ENROLLMENT_TOKEN', 'machine DPAPI', 'Install-KingsGuardSensor.ps1']],
  ['deployment guide', deployment, ['one-use token', 'machine DPAPI', 'REMOTE_SENSOR_PACKAGE.md']],
  ['security guide', security, ['single-use sensor pairing tokens', 'SHA-256 digests', 'Windows DPAPI']],
  ['threat model', threatModel, ['Remote sensor pairing', '20-minute expiry', 'bearer credential']],
  ['README', readme, ['KingsGuard-Setup-0.3.19-x64.exe', 'Pair remote endpoint', 'KingsGuard-Windows-Sensor-0.1.0.zip']],
]) {
  for (const term of terms) assert.ok(content.includes(term), `${label} is missing: ${term}`)
}

assert.doesNotMatch(agent, /add_argument\([^\n]*enrollment-token/i, 'pairing token must never be accepted in command arguments')
assert.equal(JSON.parse(packageJson).version, '0.3.19', 'desktop package version must match the documented installer')
console.log('Pairing documentation and credential boundaries are consistent.')

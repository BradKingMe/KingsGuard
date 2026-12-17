import fs from 'node:fs'

const files = ['README.md', 'WINDOWS_SENSOR.md', 'SECURITY.md', 'THREAT_MODEL.md', 'DEPLOYMENT.md']
const content = Object.fromEntries(files.map(file => [file, fs.readFileSync(file, 'utf8').toLowerCase()]))
const checks = [
  ['README.md', ['rotate a sensor key', 'shows the new secret once']],
  ['WINDOWS_SENSOR.md', ['immediately invalidates the old hmac key', 'sentinel_sensor_secret', 'a revoked sensor cannot be rotated']],
  ['SECURITY.md', ['rate-limited key rotation', 'secret is returned once']],
  ['THREAT_MODEL.md', ['until an admin rotates or revokes it', 'no automated secret delivery']],
  ['DEPLOYMENT.md', ['administrator-triggered sensor-key rotation', 'does not silently rotate keys']],
]

const missing = checks.flatMap(([file, phrases]) => phrases.filter(phrase => !content[file].includes(phrase)).map(phrase => `${file} is missing: ${phrase}`))
if (missing.length) {
  console.error(missing.join('\n'))
  process.exit(1)
}
console.log('KG_SENSOR_ROTATION_DOCS_OK')

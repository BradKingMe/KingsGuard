import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8')
const windowsSensor = read('WINDOWS_SENSOR.md')
const deployment = read('DEPLOYMENT.md')
const security = read('SECURITY.md')
const threatModel = read('THREAT_MODEL.md')
const architecture = read('ARCHITECTURE.md')
const readme = read('README.md')
const roadmap = read('ROADMAP.md')

const requirements = [
  ['Windows sensor', windowsSensor, /local encrypted outbox/i],
  ['Windows sensor capacity', windowsSensor, /64 MiB[\s\S]{0,100}100 events/i],
  ['Windows sensor failure behavior', windowsSensor, /without advancing the affected source cursor/i],
  ['Windows sensor acknowledgement', windowsSensor, /acknowledges every event/i],
  ['Windows sensor retention limit', windowsSensor, /rotates or truncates a source log/i],
  ['Windows sensor dashboard status', windowsSensor, /installed dashboard shows local collector counters/i],
  ['Windows sensor central health reporting', windowsSensor, /signed heartbeat[\s\S]{0,180}central sensor inventory/i],
  ['Windows sensor health trust boundary', threatModel, /forged by a compromised sensor[\s\S]{0,80}health hints/i],
  ['Deployment capacity and encryption', deployment, /DPAPI[\s\S]{0,100}64 MiB[\s\S]{0,40}100 events/i],
  ['Security DPAPI scope', security, /user-scoped DPAPI/i],
  ['Threat model outage risk', threatModel, /outage longer than their retention/i],
  ['Architecture outbox recovery', architecture, /DPAPI outbox[\s\S]{0,120}Sensor connectivity panel shows outbox depth/i],
  ['README visible local and remote health', readme, /Sensor connectivity panel shows the encrypted local event outbox[\s\S]{0,600}signed heartbeats report bounded queue counters to the central sensor inventory/i],
  ['Roadmap local dashboard status', roadmap, /bounded DPAPI-protected 64 MiB outbox[\s\S]{0,120}Sensor connectivity panel shows local outbox depth/i],
]

const missing = requirements.filter(([, text, pattern]) => !pattern.test(text)).map(([name]) => name)
if (missing.length) {
  console.error(`Remote sensor spool documentation is incomplete: ${missing.join(', ')}`)
  process.exit(1)
}

console.log('KG_REMOTE_SENSOR_SPOOL_DOCS_OK')

import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = name => fs.readFileSync(path.join(root, name), 'utf8')
const readme = read('README.md')
const deployment = read('DEPLOYMENT.md')
const windowsSensor = read('WINDOWS_SENSOR.md')
const responsePolicies = read('RESPONSE_POLICIES.md')
const security = read('SECURITY.md')
const roadmap = read('ROADMAP.md')
const packageJson = JSON.parse(read('desktop/package.json'))
const requirements = [
  [readme, 'scripts\\desktop.ps1', 'README gives the desktop launch command'],
  [deployment, 'KingsGuard-Setup-' + packageJson.version + '-x64.exe', 'deployment docs identify the Windows installer'],
  [deployment, 'it has no collector configuration until an administrator starts one from the GUI', 'deployment docs distinguish service installation from collector consent'],
  [deployment, 'three automatic restarts in five minutes', 'deployment docs describe bounded API runtime recovery'],
  [roadmap, 'clean-machine, reboot, upgrade/uninstall and elevated service tests', 'roadmap records the remaining service validation'],
  [readme, 'Microsoft Defender Antivirus is the real-time prevention engine', 'README explains which component provides real-time prevention'],
  [deployment, 'cannot prove that a particular click caused an event', 'deployment docs explain event-to-request correlation limits'],
  [readme, 'No matching event does not establish that a PC is threat-free', 'README describes the bounded meaning of no matching events'],
  [windowsSensor, 'last 30 days of a fixed Windows Defender Operational event allowlist', 'Windows sensor docs describe the bounded local activity query'],
  [readme, 'matches a recorded scan start, completion or cancellation by timestamp and hashed Defender scan reference', 'README explains the quick-scan lifecycle evidence'],
  [deployment, 'by request time and scan reference when available', 'deployment docs explain scan event matching'],
  [windowsSensor, 'cannot prove the request caused the scan', 'Windows sensor docs describe the causal attribution limit'],
  [security, '16-character one-way hash of the Defender scan ID', 'security docs describe scan ID minimization'],
  [deployment, '.github/workflows/windows-signed-release.yml', 'deployment docs identify the signing workflow'],
  [deployment, 'KINGSGUARD_SIGNING_PFX_BASE64', 'deployment docs name the certificate secret'],
  [deployment, 'KINGSGUARD_SIGNING_PUBLISHER', 'deployment docs name the expected signer setting'],
  [deployment, 'required reviewers', 'deployment docs require human protection on the signing environment'],
  [deployment, 'SHA-256 checksum', 'deployment docs explain installer integrity verification'],
  [readme, 'unsigned development artifacts', 'README distinguishes development installers from signed releases'],
  [security, 'Compromise of the signing key or a release runner', 'security docs describe signing credential compromise'],
  [roadmap, 'a trusted certificate and an actual signed workflow run are still outstanding', 'roadmap records certificate and signed-run limitations'],
  [security, 'returns at most 100', 'security docs state the Defender activity response limit'],
  [security, 'does not return threat names, file paths or raw event messages', 'security docs state Defender event data minimization'],
  [windowsSensor, 'Microsoft-Windows-Windows Defender/Operational', 'sensor docs list the opt-in Defender event channel'],
  [windowsSensor, 'two independent approvals', 'sensor docs describe Firewall approval controls'],
  [windowsSensor, 'read-only verification', 'sensor docs describe Firewall state verification'],
  [responsePolicies, 'the installed Windows desktop has one optional live adapter', 'response policy documents the limited live adapter'],
  [responsePolicies, 'scheduled task', 'response policy documents the bounded rollback mechanism'],
  [responsePolicies, 'cannot prove that packets are blocked end to end', 'response policy limits verification claims to local state'],
  [responsePolicies, 'no alert or AI conclusion automatically triggers a block', 'response policy states that alerts do not automatically block']
]
for (const [text, phrase, label] of requirements) {
  if (!text.toLowerCase().includes(phrase.toLowerCase())) throw new Error(`Missing: ${label}`)
}
console.log('KG_DESKTOP_DOCS_OK')

import {spawnSync} from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const workflowPath = path.join(root, '.github', 'workflows', 'windows-signed-release.yml')
const workflow = fs.readFileSync(workflowPath, 'utf8')
const build = fs.readFileSync(path.join(root, 'desktop', 'build-win.mjs'), 'utf8')
const policy = fs.readFileSync(path.join(root, 'desktop', 'build-policy.cjs'), 'utf8')
const verifier = fs.readFileSync(path.join(root, 'scripts', 'verify_windows_installer.ps1'), 'utf8')
const requirements = [
  [workflow.includes("      - 'v*'"), 'tag release trigger'],
  [workflow.includes('workflow_dispatch:'), 'manual workflow trigger'],
  [workflow.includes('permissions:\n  contents: read'), 'read-only GitHub token permissions'],
  [workflow.includes('runs-on: windows-latest'), 'Windows release runner'],
  [workflow.includes("environment: windows-code-signing"), 'protected signing environment'],
  [workflow.includes("github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"), 'manual signing limited to the default branch'],
  [workflow.includes("$env:KINGSGUARD_SIGNED_RELEASE = '1'"), 'mandatory signed-release mode'],
  [workflow.includes('${{ secrets.KINGSGUARD_SIGNING_PFX_BASE64 }}'), 'certificate secret injection'],
  [workflow.includes('${{ secrets.KINGSGUARD_SIGNING_PFX_PASSWORD }}'), 'certificate password secret injection'],
  [workflow.includes('${{ vars.KINGSGUARD_SIGNING_PUBLISHER }}'), 'expected publisher variable'],
  [workflow.includes('persist-credentials: false'), 'checkout credential removal'],
  [workflow.includes('Remove-Item -LiteralPath $certificatePath -Force'), 'temporary signing certificate cleanup'],
  [workflow.includes('actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'), 'pinned artifact upload action'],
  [workflow.includes('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'), 'pinned checkout action'],
  [workflow.includes('actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'), 'pinned Python setup action'],
  [workflow.includes('actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1'), 'pinned Node setup action'],
  [workflow.includes('SHA256SUMS.txt'), 'artifact checksum creation'],
  [workflow.includes("if ($env:GITHUB_REF_NAME -ne \"v$version\")"), 'tag and package version match'],
  [build.includes('--config.win.forceCodeSigning=true'), 'electron-builder mandatory signing option'],
  [policy.includes('WIN_CSC_LINK or CSC_LINK') && policy.includes('KINGSGUARD_SIGNING_PUBLISHER'), 'fail-closed signer configuration'],
  [verifier.includes('SignatureStatus]::Valid') && verifier.includes('SignerCertificate.Subject'), 'Authenticode signature and publisher verification'],
]
const missing = requirements.filter(([passed]) => !passed).map(([, label]) => label)
if (missing.length) throw new Error(`Windows signing workflow is missing: ${missing.join(', ')}`)
const python = path.join(root, '.venv', 'Scripts', 'python.exe')
const yamlCheck = spawnSync(python, ['-c', 'import sys, yaml; yaml.safe_load(open(sys.argv[1], encoding="utf-8"))', workflowPath], {
  encoding: 'utf8',
  windowsHide: true,
})
if (yamlCheck.error || yamlCheck.status !== 0) throw new Error('The Windows signing workflow is not valid YAML.')
console.log('KG_WINDOWS_SIGNING_WORKFLOW_OK')

import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8')
const requirements = [
  ['README boundary', read('README.md'), /one organization per KingsGuard server[\s\S]{0,100}not a tenant security boundary/i],
  ['Architecture boundary', read('ARCHITECTURE.md'), /no cross-tenant authorization layer[\s\S]{0,300}does not create row-level tenant isolation/i],
  ['Deployment boundary', read('DEPLOYMENT.md'), /single organization hosted by this server[\s\S]{0,100}does not isolate records by tenant/i],
  ['Security boundary', read('SECURITY.md'), /one named organization profile[\s\S]{0,140}no row-level multi-tenant isolation/i],
  ['Threat model boundary', read('THREAT_MODEL.md'), /named organization profile[\s\S]{0,100}does not separate tenants/i],
  ['Roadmap boundary', read('ROADMAP.md'), /persisted organization profile[\s\S]{0,100}not multi-tenant isolation/i],
]

const missing = requirements.filter(([, text, pattern]) => !pattern.test(text)).map(([name]) => name)
if (missing.length) {
  console.error(`Organization profile documentation is incomplete: ${missing.join(', ')}`)
  process.exit(1)
}

console.log('KG_ORGANIZATION_PROFILE_DOCS_OK')

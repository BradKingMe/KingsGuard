import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {setTimeout as delay} from 'node:timers/promises'
import {resolve,join} from 'node:path'
import {randomUUID} from 'node:crypto'

const root=resolve(import.meta.dirname,'..')
const backend=join(root,'backend')
const python=join(root,'.venv',process.platform==='win32'?'Scripts/python.exe':'bin/python')
const env={...process.env,SENTINEL_ENVIRONMENT:'development',SENTINEL_LOCAL_AUTH:'true',SENTINEL_SECURE_COOKIES:'false',SENTINEL_LLM_PROVIDER:'offline',SENTINEL_SIMULATION_ENABLED:'true',SENTINEL_ALLOWED_ORIGINS:'["http://127.0.0.1:15173"]',SENTINEL_DATABASE_URL:`sqlite:///./sentinel-e2e-${process.pid}-${randomUUID().slice(0,8)}.db`,VITE_API_TARGET:'http://127.0.0.1:18321'}
let children=[]
function start(command,args,cwd){const child=spawn(command,args,{cwd,env,stdio:'inherit',windowsHide:true});children.push(child);child.on('exit',(code)=>{if(code!==null&&code!==0)shutdown(code)});return child}
function shutdown(code=0){for(const child of children){if(child&&!child.killed)child.kill()}process.exit(code)}
process.on('SIGINT',()=>shutdown());process.on('SIGTERM',()=>shutdown());process.on('exit',()=>{for(const child of children)if(!child.killed)child.kill()})
const migration=spawn(python,['-m','alembic','upgrade','head'],{cwd:backend,env,stdio:'inherit',windowsHide:true})
const [migrationCode]=await once(migration,'exit')
if(migrationCode!==0)process.exit(migrationCode||1)
const initialization=spawn(python,['-m','sentinel.cli','init'],{cwd:backend,env,stdio:'inherit',windowsHide:true})
const [initCode]=await once(initialization,'exit')
if(initCode!==0)process.exit(initCode||1)
const credentialCheck=spawn(python,['-c',`import os; from sqlalchemy import select; from sentinel.db import SessionLocal; from sentinel.models import User; from sentinel.security import passwords; db=SessionLocal(); user=db.scalar(select(User).where(User.username==os.environ["SENTINEL_ADMIN_USERNAME"])); print("E2E bootstrap credentials:", "verified" if user and passwords.verify(user.password_hash,os.environ["SENTINEL_ADMIN_PASSWORD"]) else "mismatch"); db.close()`],{cwd:backend,env,stdio:'inherit',windowsHide:true})
const [credentialCode]=await once(credentialCheck,'exit')
if(credentialCode!==0)process.exit(credentialCode||1)
start(python,['-m','uvicorn','sentinel.api:app','--host','127.0.0.1','--port','18321','--no-access-log','--proxy-headers','--forwarded-allow-ips=127.0.0.1'],backend)
start(python,['-m','sentinel.worker'],backend)
start(process.execPath,['node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','15173','--strictPort'],join(root,'frontend'))
for(let attempt=0;attempt<90;attempt++){
  try {await fetch('http://127.0.0.1:18321/api/health',{signal:AbortSignal.timeout(1000)});await fetch('http://127.0.0.1:15173',{signal:AbortSignal.timeout(1000)});console.log('E2E API and Vite are ready.');break}
  catch {if(attempt===89){console.error('E2E services did not become ready.');shutdown(1)}await delay(500)}
}
await new Promise(()=>{})

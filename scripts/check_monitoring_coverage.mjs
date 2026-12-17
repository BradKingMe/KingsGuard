import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {execFileSync} from 'node:child_process'

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..')
const read=relative=>fs.readFileSync(path.join(root,relative),'utf8')
const readme=read('README.md')
const component=read('frontend/src/main.tsx')
const model=read('frontend/src/coverage.ts')
const required=[
  [readme,'Monitoring coverage','README must describe the monitoring coverage snapshot.'],
  [readme,'does not prove every event source is configured','README must distinguish sensor registration from source completeness.'],
  [readme,'quiet event stream as an all-clear','README must not imply quiet telemetry means safe.'],
  [component,'Status snapshot · not an all-clear','Overview must label the snapshot as non-conclusive.'],
  [component,'An enabled sensor does not prove every source is configured','Overview must disclose the limit of sensor attachment.'],
  [model,'outboxBacklogSensors','Coverage model must include durable queue health.'],
  [model,'captureRunsWithIncompleteDiagnostics','Coverage model must preserve unknown capture diagnostics.'],
]
const problems=required.filter(([text,needle])=>!text.includes(needle)).map(([, ,message])=>message)
if(problems.length){console.error(problems.join('\n'));process.exit(1)}
const args=new Set(process.argv.slice(2))
if(args.has('--coverage-e2e')||args.has('--full-e2e')){
  const frontend=path.join(root,'frontend')
  const isWindows=process.platform==='win32'
  const shell=isWindows?process.env.ComSpec||'cmd.exe':'npm'
  const testArgs=isWindows
    ? ['/d','/s','/c',args.has('--coverage-e2e')?'npm.cmd run test:e2e -- --grep coverage':'npm.cmd run test:e2e']
    : ['run','test:e2e',...(args.has('--coverage-e2e')?['--','--grep','coverage']:[])]
  try{
    execFileSync(shell,testArgs,{cwd:frontend,stdio:'inherit',timeout:600_000})
  }catch(error){
    console.error('Monitoring coverage browser checks failed.')
    process.exit(1)
  }
  console.log(args.has('--coverage-e2e')?'KG_COVERAGE_E2E_OK':'KG_COVERAGE_FULL_E2E_OK')
}else{
  console.log('KG_COVERAGE_DOCS_OK')
}

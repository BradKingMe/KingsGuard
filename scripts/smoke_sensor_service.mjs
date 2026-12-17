import {spawn} from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const executable = path.resolve(process.argv[2] || '')
if (!fs.existsSync(executable)) throw new Error('Pass the packaged KingsGuardRuntime.exe path.')

const parent = path.resolve(os.tmpdir())
const root = fs.mkdtempSync(path.join(parent, 'kg-sensor-worker-smoke-'))
const relative = path.relative(parent, root)
if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('Temporary smoke directory is outside the system temp folder.')
const config = path.join(root, 'control', 'sensor-service.json')
const status = path.join(root, 'status', 'sensor-service-status.json')
fs.mkdirSync(path.dirname(config), {recursive: true})
fs.mkdirSync(path.dirname(status), {recursive: true})

const child = spawn(executable, ['--sensor-service-worker', '--config', config, '--status', status], {
  cwd: root,
  env: {...process.env, PROGRAMDATA: root},
  stdio: ['pipe', 'ignore', 'pipe'],
  windowsHide: true,
})
let stderr = ''
let spawnError = null
child.stderr.setEncoding('utf8')
child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4000) })
child.on('error', error => { spawnError = error })

const deadline = Date.now() + 10000
let validIdleStatus = false
try {
  while (Date.now() < deadline) {
    if (spawnError) throw new Error(`Sensor service worker could not start: ${spawnError.message}`)
    if (child.exitCode !== null) throw new Error(`Sensor service worker exited early (${child.exitCode}): ${stderr}`)
    try {
      const current = JSON.parse(fs.readFileSync(status, 'utf8'))
      if (current.service === 'KingsGuardSensorService' && current.collector_status === 'idle') {
        validIdleStatus = true
        break
      }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  if (!validIdleStatus) throw new Error(`Sensor service worker did not report idle status: ${stderr}`)
  child.stdin.end()
  const exitCode = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Sensor service worker did not stop after its control pipe closed.')), 5000)
    child.once('exit', code => { clearTimeout(timeout); resolve(code) })
    child.once('error', error => { clearTimeout(timeout); reject(error) })
  })
  if (exitCode !== 0) throw new Error(`Sensor service worker returned ${exitCode}: ${stderr}`)
  console.log('KG_SENSOR_SERVICE_SMOKE_OK')
} finally {
  if (child.exitCode === null && child.pid) {
    child.kill()
    await Promise.race([
      new Promise(resolve => child.once('exit', resolve)),
      new Promise(resolve => setTimeout(resolve, 5000)),
    ])
  }
  fs.rmSync(root, {recursive: true, force: true})
}

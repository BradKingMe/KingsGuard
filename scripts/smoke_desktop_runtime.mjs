import {spawn} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'

const [runtimeArg, frontendArg] = process.argv.slice(2)
if (!runtimeArg || !frontendArg) {
  console.error('Usage: node smoke_desktop_runtime.mjs <runtime-exe> <frontend-dist>')
  process.exit(2)
}

const runtime = path.resolve(runtimeArg)
const frontend = path.resolve(frontendArg)
if (!fs.existsSync(runtime) || !fs.existsSync(path.join(frontend, 'index.html'))) {
  throw new Error('The bundled runtime executable or desktop frontend is missing.')
}

function unusedLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address === 'string') {
        server.close()
        reject(new Error('Could not select a loopback port for the runtime smoke check.'))
        return
      }
      server.close(error => error ? reject(error) : resolve(address.port))
    })
  })
}

const port = await unusedLoopbackPort()
const origin = `http://127.0.0.1:${port}`
const controlToken = randomBytes(48).toString('base64url')
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'kingsguard-desktop-smoke-'))
const safeEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('SENTINEL_')))
Object.assign(safeEnv, {
  SENTINEL_ENVIRONMENT: 'desktop',
  SENTINEL_LOCAL_AUTH: 'true',
  SENTINEL_SECURE_COOKIES: 'false',
  SENTINEL_SIMULATION_ENABLED: 'true',
  SENTINEL_DESKTOP_MODE: 'true',
  SENTINEL_DESKTOP_ORIGIN: origin,
  SENTINEL_DESKTOP_CONTROL_TOKEN: controlToken,
  SENTINEL_DESKTOP_FRONTEND_DIR: frontend,
  SENTINEL_ENV_FILE: path.join(tempRoot, 'desktop.env'),
  SENTINEL_RUNTIME_DATA_DIR: tempRoot,
  SENTINEL_DATABASE_URL: `sqlite:///${path.join(tempRoot, 'smoke.db').replaceAll('\\', '/')}`,
  SENTINEL_SECRET_KEY: randomBytes(48).toString('base64url'),
  SENTINEL_AUDIT_KEY: randomBytes(48).toString('base64url'),
  SENTINEL_REDIS_URL: ''
})

const child = spawn(runtime, ['--desktop-runtime', '--port', String(port)], {
  cwd: tempRoot,
  env: safeEnv,
  windowsHide: true,
  stdio: ['ignore', 'pipe', 'pipe']
})
let output = ''
const append = chunk => { output = `${output}${chunk}`.slice(-12000) }
child.stdout.on('data', append)
child.stderr.on('data', append)
const exited = new Promise(resolve => child.once('exit', (code, signal) => resolve({code, signal})))

async function stopRuntime() {
  if (child.exitCode !== null || child.signalCode !== null) return
  try {
    await fetch(`${origin}/api/desktop/stop`, {
      method: 'POST',
      headers: {'X-KingsGuard-Desktop-Control': controlToken},
      signal: AbortSignal.timeout(3000)
    })
  } catch {}
  const result = await Promise.race([exited, delay(12000).then(() => null)])
  if (result === null) {
    child.kill()
    await Promise.race([exited, delay(3000)])
  }
}

try {
  let healthy = false
  const deadline = Date.now() + 45000
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Bundled runtime exited early (${child.exitCode}).`)
    try {
      const response = await fetch(`${origin}/api/health`, {signal: AbortSignal.timeout(1500)})
      if (response.ok && (await response.json()).service === 'KingsGuard') {
        const consoleResponse = await fetch(origin, {signal: AbortSignal.timeout(1500)})
        const html = await consoleResponse.text()
        if (!consoleResponse.ok || !html.includes('<div id="root">')) {
          throw new Error('Bundled runtime did not serve the desktop console.')
        }
        healthy = true
        break
      }
    } catch (error) {
      if (error.message.includes('Bundled runtime did not serve')) throw error
    }
    await delay(250)
  }
  if (!healthy) throw new Error('Bundled runtime did not become healthy within 45 seconds.')
  await stopRuntime()
  const exit = await Promise.race([exited, delay(1000).then(() => null)])
  if (!exit || exit.code !== 0) throw new Error(`Bundled runtime did not shut down cleanly: ${JSON.stringify(exit)}.`)
  console.log('KG_DESKTOP_RUNTIME_SMOKE_OK')
} catch (error) {
  await stopRuntime()
  console.error(error.message)
  if (output) console.error(output)
  process.exitCode = 1
} finally {
  const safeRoot = path.resolve(tempRoot)
  if (path.dirname(safeRoot) !== path.resolve(os.tmpdir()) || !path.basename(safeRoot).startsWith('kingsguard-desktop-smoke-')) {
    throw new Error('Refusing to remove the unexpected desktop smoke-test data path.')
  }
  fs.rmSync(safeRoot, {recursive: true, force: true})
}

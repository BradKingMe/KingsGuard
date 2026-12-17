'use strict'

const {app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, net: electronNet, safeStorage, Tray} = require('electron')
const {spawn} = require('node:child_process')
const crypto = require('node:crypto')
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const {pathToFileURL} = require('node:url')
const {createRestartPolicy} = require('./runtime-recovery.cjs')

const PROJECT_ROOT = path.resolve(__dirname, '..')
const PRODUCT = 'KingsGuard'
let runtime = null
let mainWindow = null
let tray = null
let logStream = null
let quitting = false
let runtimeOrigin = null
let runtimeControlToken = null
let trustedNavigationOrigin = null
let shutdownStarted = false
let runtimeHasStarted = false
let runtimeRestartTimer = null
let runtimeRestartInProgress = false
let connectionWindow = null
let activeHubOrigin = null
let connectionStatusMessage = ''
const runtimeRestartPolicy = createRestartPolicy()

function windowOptions(preloadPath) {
  return {
    width: 1480,
    height: 960,
    minWidth: 1000,
    minHeight: 680,
    show: false,
    backgroundColor: '#0b1118',
    title: PRODUCT,
    autoHideMenuBar: true,
    webPreferences: {
      preload: preloadPath,
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      experimentalFeatures: false
    }
  }
}

function isTrustedNavigation(candidate, origin) {
  try {
    const parsed = new URL(candidate)
    const expected = new URL(origin)
    if (parsed.origin !== expected.origin || parsed.username || parsed.password) return false
    if (expected.protocol === 'http:') return parsed.protocol === 'http:' && parsed.hostname === '127.0.0.1'
    return expected.protocol === 'https:' && parsed.protocol === 'https:'
  } catch {
    return false
  }
}

function validateHubOrigin(value) {
  if (typeof value !== 'string' || value.length > 2048) throw new Error('Enter a valid HTTPS address for your KingsGuard home hub.')
  let parsed
  try {
    parsed = new URL(value.trim())
  } catch {
    throw new Error('Enter a valid HTTPS address for your KingsGuard home hub.')
  }
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password ||
      !['', '/'].includes(parsed.pathname) || parsed.search || parsed.hash) {
    throw new Error('Use an HTTPS origin only, such as https://home-hub.example:8443. Do not include a username, path, or query.')
  }
  return parsed.origin
}

function hubConnectionFile() {
  return path.join(app.getPath('userData'), 'hub-connection.json')
}

function readSavedHubOrigin() {
  try {
    const saved = JSON.parse(fs.readFileSync(hubConnectionFile(), 'utf8'))
    if (saved.version !== 1) return null
    return validateHubOrigin(saved.origin)
  } catch {
    return null
  }
}

function saveHubOrigin(origin) {
  const filename = hubConnectionFile()
  const temporary = `${filename}.tmp`
  fs.writeFileSync(temporary, JSON.stringify({version: 1, origin}), {mode: 0o600})
  fs.rmSync(filename, {force: true})
  fs.renameSync(temporary, filename)
}

function clearSavedHubOrigin() {
  fs.rmSync(hubConnectionFile(), {force: true})
}

async function verifyHub(origin) {
  const response = await electronNet.fetch(origin + '/api/health', {
    headers: {Accept: 'application/json'},
    redirect: 'error',
    signal: AbortSignal.timeout(5000)
  })
  if (!response.ok) throw new Error(`The hub returned HTTP ${response.status}.`)
  const declaredLength = Number(response.headers.get('content-length') || 0)
  if (declaredLength > 4096) throw new Error('The hub health response was unexpectedly large.')
  if (!response.body) throw new Error('The hub did not return a readable health response.')
  const reader = response.body.getReader()
  const chunks = []
  let totalBytes = 0
  try {
    while (true) {
      const {done, value} = await reader.read()
      if (done) break
      totalBytes += value.byteLength
      if (totalBytes > 4096) {
        await reader.cancel()
        throw new Error('The hub health response was unexpectedly large.')
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const bytes = new Uint8Array(totalBytes)
  let offset = 0
  for (const chunk of chunks) {
    bytes.set(chunk, offset)
    offset += chunk.byteLength
  }
  let health
  try {
    health = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes))
  } catch {
    throw new Error('The address did not return the KingsGuard health response.')
  }
  if (health.service !== 'KingsGuard' || health.status !== 'ok') {
    throw new Error('The address did not identify itself as a healthy KingsGuard hub.')
  }
}

function chooseLoopbackPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      if (!address || typeof address === 'string') {
        server.close()
        reject(new Error('Could not select a local KingsGuard port'))
        return
      }
      server.close(error => error ? reject(error) : resolve(address.port))
    })
  })
}

function writeRuntimeLog(chunk) {
  if (logStream) logStream.write(chunk)
}

function prepareLogFile() {
  const dir = path.join(app.getPath('userData'), 'logs')
  fs.mkdirSync(dir, {recursive: true})
  const filename = path.join(dir, 'runtime.log')
  try {
    if (fs.statSync(filename).size > 5 * 1024 * 1024) {
      const previous = `${filename}.1`
      fs.rmSync(previous, {force: true})
      fs.renameSync(filename, previous)
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
  }
  logStream = fs.createWriteStream(filename, {flags: 'a', mode: 0o600})
}

async function localKeys() {
  if (!await safeStorage.isAsyncEncryptionAvailable()) {
    throw new Error('Windows credential protection is unavailable; KingsGuard will not store local encryption keys.')
  }
  const keyFile = path.join(app.getPath('userData'), 'local-keys.json')
  try {
    const saved = JSON.parse(fs.readFileSync(keyFile, 'utf8'))
    if (saved.version !== 1 || !saved.secret || !saved.audit) throw new Error('Invalid local key file')
    const secret = await safeStorage.decryptStringAsync(Buffer.from(saved.secret, 'base64'))
    const audit = await safeStorage.decryptStringAsync(Buffer.from(saved.audit, 'base64'))
    if (secret.shouldReEncrypt || audit.shouldReEncrypt) {
      const refreshed = {
        version: 1,
        secret: (await safeStorage.encryptStringAsync(secret.result)).toString('base64'),
        audit: (await safeStorage.encryptStringAsync(audit.result)).toString('base64')
      }
      const temp = `${keyFile}.tmp`
      fs.writeFileSync(temp, JSON.stringify(refreshed), {mode: 0o600})
      fs.renameSync(temp, keyFile)
    }
    return {secret: secret.result, audit: audit.result}
  } catch (error) {
    if (error.code !== 'ENOENT') {
      throw new Error('KingsGuard could not decrypt its local keys. Preserve the local data folder for recovery.')
    }
    if (fs.existsSync(path.join(app.getPath('userData'), 'kingsguard.db'))) {
      throw new Error('KingsGuard local keys are missing while its database exists. Preserve the local data folder.')
    }
    const keys = {
      secret: crypto.randomBytes(48).toString('base64url'),
      audit: crypto.randomBytes(48).toString('base64url')
    }
    const saved = {
      version: 1,
      secret: (await safeStorage.encryptStringAsync(keys.secret)).toString('base64'),
      audit: (await safeStorage.encryptStringAsync(keys.audit)).toString('base64')
    }
    const temp = `${keyFile}.tmp`
    fs.writeFileSync(temp, JSON.stringify(saved), {mode: 0o600, flag: 'wx'})
    fs.renameSync(temp, keyFile)
    return keys
  }
}

async function runtimeEnvironment(port) {
  const userData = app.getPath('userData')
  const frontendDir = app.isPackaged ? path.join(process.resourcesPath, 'frontend') : path.join(PROJECT_ROOT, 'frontend', 'dist')
  if (!fs.existsSync(path.join(frontendDir, 'index.html'))) {
    throw new Error('KingsGuard dashboard assets are missing. Rebuild the desktop package.')
  }
  const keys = await localKeys()
  runtimeControlToken = crypto.randomBytes(48).toString('base64url')
  const env = {...process.env}
  for (const name of Object.keys(env)) if (name.startsWith('SENTINEL_')) delete env[name]
  Object.assign(env, {
    SENTINEL_ENVIRONMENT: 'desktop',
    SENTINEL_LOCAL_AUTH: 'true',
    SENTINEL_SECURE_COOKIES: 'false',
    SENTINEL_SIMULATION_ENABLED: 'true',
    SENTINEL_DESKTOP_MODE: 'true',
    SENTINEL_DESKTOP_ORIGIN: `http://127.0.0.1:${port}`,
    SENTINEL_DESKTOP_CONTROL_TOKEN: runtimeControlToken,
    SENTINEL_DESKTOP_FRONTEND_DIR: frontendDir,
    SENTINEL_DESKTOP_SENSOR_SERVICE_CONFIG: path.join(process.env.ProgramData || 'C:\\ProgramData', 'KingsGuard', 'control', 'sensor-service.json'),
    SENTINEL_DESKTOP_SENSOR_SERVICE_STATUS: path.join(process.env.ProgramData || 'C:\\ProgramData', 'KingsGuard', 'status', 'sensor-service-status.json'),
    SENTINEL_ENV_FILE: path.join(userData, 'desktop.env'),
    SENTINEL_RUNTIME_DATA_DIR: userData,
    SENTINEL_DATABASE_URL: `sqlite:///${path.join(userData, 'kingsguard.db').replaceAll('\\', '/')}`,
    SENTINEL_SECRET_KEY: keys.secret,
    SENTINEL_AUDIT_KEY: keys.audit,
    SENTINEL_REDIS_URL: ''
  })
  return env
}

function runtimeCommand(port) {
  if (app.isPackaged) {
    const executable = path.join(process.resourcesPath, 'runtime', 'KingsGuardRuntime.exe')
    if (!fs.existsSync(executable)) throw new Error('KingsGuard runtime is missing from this installation.')
    return {executable, args: ['--desktop-runtime', '--port', String(port)], cwd: app.getPath('userData')}
  }
  return {
    executable: path.join(PROJECT_ROOT, '.venv', 'Scripts', 'python.exe'),
    args: ['-m', 'sentinel.desktop_runtime', '--port', String(port)],
    cwd: path.join(PROJECT_ROOT, 'backend')
  }
}

async function startRuntime() {
  const port = await chooseLoopbackPort()
  if (quitting) throw new Error('KingsGuard is shutting down.')
  const {executable, args, cwd} = runtimeCommand(port)
  if (!fs.existsSync(executable)) throw new Error('KingsGuard runtime was not found: ' + executable)
  const env = await runtimeEnvironment(port)
  if (quitting) throw new Error('KingsGuard is shutting down.')
  const origin = 'http://127.0.0.1:' + port
  runtimeOrigin = origin
  prepareLogFile()
  runtime = spawn(executable, args, {
    cwd,
    env,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  const child = runtime
  child.stdout.on('data', writeRuntimeLog)
  child.stderr.on('data', writeRuntimeLog)
  child.on('error', error => writeRuntimeLog('Runtime launch failed: ' + error.message + '\n'))
  child.on('exit', (code, signal) => {
    writeRuntimeLog('Runtime exited: code=' + code + ' signal=' + signal + '\n')
    if (runtime === child) runtime = null
    if (!quitting && app.isReady() && runtimeHasStarted) {
      scheduleRuntimeRestart('unexpected exit code=' + code + ' signal=' + signal)
    }
  })
  const until = Date.now() + 45000
  let ready = false
  try {
    while (Date.now() < until) {
      if (quitting) throw new Error('KingsGuard is shutting down.')
      if (child.exitCode !== null) throw new Error('KingsGuard runtime stopped before it became ready.')
      try {
        const response = await fetch(origin + '/api/health', {signal: AbortSignal.timeout(1500)})
        if (response.ok && (await response.json()).service === 'KingsGuard') {
          ready = true
          return origin
        }
      } catch {}
      await new Promise(resolve => setTimeout(resolve, 300))
    }
    throw new Error('KingsGuard did not become ready in time. Review the runtime log in the KingsGuard data folder.')
  } finally {
    if (!ready && child.exitCode === null) child.kill()
  }
}

function loginAtStartup() {
  if (!app.isPackaged) return false
  return app.getLoginItemSettings({path: process.execPath, args: ['--background']}).openAtLogin
}

function setLoginAtStartup(enabled) {
  if (!app.isPackaged) return
  app.setLoginItemSettings({openAtLogin: enabled, path: process.execPath, args: ['--background']})
  fs.writeFileSync(path.join(app.getPath('userData'), 'startup-enabled'), enabled ? '1' : '0', {mode: 0o600})
  installTrayMenu()
}

function initializeLoginAtStartup() {
  if (!app.isPackaged) return
  const preference = path.join(app.getPath('userData'), 'startup-enabled')
  if (!fs.existsSync(preference)) setLoginAtStartup(true)
}

function installTrayMenu() {
  if (!tray) return
  tray.setContextMenu(Menu.buildFromTemplate([
    {label: 'Open KingsGuard', click: () => showMainWindow()},
    {label: 'Connect to a home hub…', click: () => openConnectionWindow()},
    {label: 'Switch to this PC’s local data', enabled: Boolean(activeHubOrigin) || !runtime, click: () => { void switchToLocal().catch(showConnectionError) }},
    {type: 'separator'},
    {label: 'Start KingsGuard when I sign in', type: 'checkbox', checked: loginAtStartup(), click: item => setLoginAtStartup(item.checked)},
    {type: 'separator'},
    {label: 'Quit KingsGuard and stop local monitoring', click: () => { quitting = true; app.quit() }}
  ]))
}

function createTray() {
  const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32"><path fill="#57d6ae" d="M16 2 28 7v8c0 8-5 13-12 16C9 28 4 23 4 15V7z"/><path fill="#0b1118" d="m13.7 21-5-5 2-2 3 3 7-7 2 2z"/></svg>'
  tray = new Tray(nativeImage.createFromDataURL(`data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`))
  tray.setToolTip('KingsGuard is running. Close this menu with Quit to stop local monitoring.')
  tray.on('click', () => showMainWindow())
  tray.on('double-click', () => showMainWindow())
  installTrayMenu()
}

function showMainWindow() {
  if (mainWindow) {
    mainWindow.show()
    mainWindow.focus()
  } else if (connectionWindow && !connectionWindow.isDestroyed()) {
    connectionWindow.show()
    connectionWindow.focus()
  } else {
    openConnectionWindow()
  }
}

async function createMainWindow(origin) {
  trustedNavigationOrigin = origin
  mainWindow = new BrowserWindow(windowOptions(path.join(__dirname, 'preload.cjs')))
  mainWindow.webContents.setWindowOpenHandler(() => ({action: 'deny'}))
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!isTrustedNavigation(url, trustedNavigationOrigin)) event.preventDefault()
  })
  mainWindow.webContents.on('will-redirect', (event, url) => {
    if (!isTrustedNavigation(url, trustedNavigationOrigin)) event.preventDefault()
  })
  mainWindow.on('close', event => {
    if (!quitting) {
      event.preventDefault()
      mainWindow.hide()
    }
  })
  mainWindow.once('ready-to-show', () => {
    if (!process.argv.includes('--background')) mainWindow.show()
  })
  await mainWindow.loadURL(origin)
}

function connectionPageUrl() {
  return pathToFileURL(path.join(__dirname, 'connect.html')).href
}

function isConnectionSender(event) {
  return Boolean(connectionWindow && !connectionWindow.isDestroyed() &&
    event.sender === connectionWindow.webContents && event.senderFrame?.url === connectionPageUrl())
}

function openConnectionWindow() {
  if (connectionWindow && !connectionWindow.isDestroyed()) {
    connectionWindow.show()
    connectionWindow.focus()
    return
  }
  const options = windowOptions(path.join(__dirname, 'connect-preload.cjs'))
  Object.assign(options, {width: 600, height: 500, minWidth: 560, minHeight: 460, resizable: true, title: 'Connect KingsGuard'})
  connectionWindow = new BrowserWindow(options)
  connectionWindow.webContents.setWindowOpenHandler(() => ({action: 'deny'}))
  connectionWindow.webContents.on('will-navigate', (event, url) => {
    if (url !== connectionPageUrl()) event.preventDefault()
  })
  connectionWindow.webContents.on('will-redirect', (event, url) => {
    if (url !== connectionPageUrl()) event.preventDefault()
  })
  connectionWindow.once('ready-to-show', () => connectionWindow?.show())
  connectionWindow.on('closed', () => { connectionWindow = null })
  void connectionWindow.loadFile(path.join(__dirname, 'connect.html'))
}

function registerConnectionIpc() {
  ipcMain.handle('kingsguard-connection:get-state', event => {
    if (!isConnectionSender(event)) throw new Error('Connection settings are unavailable to this window.')
    return {origin: readSavedHubOrigin() || '', message: connectionStatusMessage}
  })
  ipcMain.handle('kingsguard-connection:connect', async (event, value) => {
    if (!isConnectionSender(event)) throw new Error('Connection settings are unavailable to this window.')
    const origin = validateHubOrigin(value)
    await verifyHub(origin)

    if (mainWindow && !mainWindow.isDestroyed()) {
      trustedNavigationOrigin = origin
      await mainWindow.loadURL(origin)
      mainWindow.show()
      mainWindow.focus()
    } else {
      await createMainWindow(origin)
      mainWindow.show()
    }

    saveHubOrigin(origin)
    activeHubOrigin = origin
    connectionStatusMessage = `Connected to ${origin}.`
    runtimeHasStarted = false
    if (runtimeRestartTimer) {
      clearTimeout(runtimeRestartTimer)
      runtimeRestartTimer = null
    }
    if (runtime && runtime.exitCode === null) await stopRuntimeGracefully()
    installTrayMenu()
    if (connectionWindow && !connectionWindow.isDestroyed()) connectionWindow.close()
    return {ok: true, origin}
  })
  ipcMain.handle('kingsguard-connection:use-local', async event => {
    if (!isConnectionSender(event)) throw new Error('Connection settings are unavailable to this window.')
    await switchToLocal()
    return {ok: true}
  })
}

async function switchToLocal() {
  clearSavedHubOrigin()
  activeHubOrigin = null
  connectionStatusMessage = ''
  if (runtime && runtime.exitCode === null && runtimeOrigin) {
    runtimeHasStarted = true
    if (mainWindow && !mainWindow.isDestroyed()) {
      trustedNavigationOrigin = runtimeOrigin
      await mainWindow.loadURL(runtimeOrigin)
      mainWindow.show()
      mainWindow.focus()
    }
  } else {
    runtimeHasStarted = false
    const origin = await startRuntime()
    if (mainWindow && !mainWindow.isDestroyed()) {
      trustedNavigationOrigin = origin
      await mainWindow.loadURL(origin)
      mainWindow.show()
      mainWindow.focus()
    } else {
      await createMainWindow(origin)
      mainWindow.show()
    }
    runtimeHasStarted = true
  }
  installTrayMenu()
  if (connectionWindow && !connectionWindow.isDestroyed()) connectionWindow.close()
}

function showConnectionError(error) {
  connectionStatusMessage = error instanceof Error ? error.message : 'KingsGuard could not change its connection.'
  if (connectionWindow && !connectionWindow.isDestroyed()) {
    connectionWindow.webContents.send('kingsguard-connection:status', connectionStatusMessage)
    connectionWindow.show()
    connectionWindow.focus()
  } else {
    dialog.showErrorBox('KingsGuard connection failed', connectionStatusMessage)
  }
}

function scheduleRuntimeRestart(reason) {
  if (quitting || !app.isReady() || !runtimeHasStarted || runtimeRestartTimer || runtimeRestartInProgress) return
  const delay = runtimeRestartPolicy.nextDelay()
  if (delay === null) {
    writeRuntimeLog('Runtime recovery stopped after its restart limit: ' + reason + '\n')
    if (tray) tray.setToolTip('KingsGuard needs to be reopened.')
    quitting = true
    dialog.showErrorBox(
      'KingsGuard could not recover',
      'The local KingsGuard service stopped repeatedly. Reopen KingsGuard from the Start menu. Review runtime.log in the KingsGuard data folder if the problem continues.'
    )
    app.quit()
    return
  }

  writeRuntimeLog('Scheduling local runtime recovery in ' + delay + ' ms: ' + reason + '\n')
  if (tray) tray.setToolTip('KingsGuard is restoring its local monitoring service.')
  runtimeRestartTimer = setTimeout(async () => {
    runtimeRestartTimer = null
    if (quitting) return
    runtimeRestartInProgress = true
    let restartError = null
    try {
      const origin = await startRuntime()
      if (mainWindow && !mainWindow.isDestroyed()) {
        trustedNavigationOrigin = origin
        await mainWindow.loadURL(origin)
        mainWindow.show()
        mainWindow.focus()
      } else {
        await createMainWindow(origin)
      }
      if (tray) tray.setToolTip('KingsGuard is running. Close this menu with Quit to stop local monitoring.')
      writeRuntimeLog('Local KingsGuard runtime recovered.\n')
    } catch (error) {
      restartError = error
      writeRuntimeLog('Local runtime recovery failed: ' + error.message + '\n')
      if (runtime && runtime.exitCode === null) await stopRuntimeGracefully()
    } finally {
      runtimeRestartInProgress = false
    }
    if (restartError && !quitting) scheduleRuntimeRestart(restartError.message)
  }, delay)
}

async function stopRuntimeGracefully() {
  if (!runtime || runtime.exitCode !== null) return
  const child = runtime
  const exited = new Promise(resolve => child.once('exit', resolve))
  try {
    await fetch(runtimeOrigin + '/api/desktop/stop', {
      method: 'POST',
      headers: {'X-KingsGuard-Desktop-Control': runtimeControlToken || ''},
      signal: AbortSignal.timeout(3000)
    })
  } catch {}
  await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 12000))])
  if (child.exitCode === null) child.kill()
}

if (require.main === module) {
  app.setName(PRODUCT)
  app.setPath('userData', path.join(app.getPath('appData'), PRODUCT))
  app.setAppUserModelId('com.kingsguard.desktop')
  const lock = app.requestSingleInstanceLock()
  if (!lock) {
    app.quit()
  } else {
    app.on('second-instance', () => showMainWindow())
    app.whenReady().then(async () => {
      try {
        initializeLoginAtStartup()
        createTray()
        registerConnectionIpc()
        const savedHub = readSavedHubOrigin()
        if (savedHub) {
          try {
            await verifyHub(savedHub)
            activeHubOrigin = savedHub
            connectionStatusMessage = `Connected to ${savedHub}.`
            await createMainWindow(savedHub)
            installTrayMenu()
            return
          } catch (error) {
            connectionStatusMessage = `Could not reach the saved hub at ${savedHub}. ${error.message} Check that the hub is running, then retry or switch to this PC’s local data.`
            openConnectionWindow()
            installTrayMenu()
            return
          }
        }
        const origin = await startRuntime()
        await createMainWindow(origin)
        runtimeHasStarted = true
        installTrayMenu()
      } catch (error) {
        if (!quitting) dialog.showErrorBox('KingsGuard could not start', error.message)
        app.quit()
      }
    })
    app.on('before-quit', event => {
      if (shutdownStarted) {
        if (logStream) logStream.end()
        return
      }
      shutdownStarted = true
      quitting = true
      if (runtimeRestartTimer) {
        clearTimeout(runtimeRestartTimer)
        runtimeRestartTimer = null
      }
      if (runtime && runtime.exitCode === null) {
        event.preventDefault()
        void stopRuntimeGracefully().finally(() => {
          if (logStream) logStream.end()
          app.quit()
        })
      } else if (logStream) {
        logStream.end()
      }
    })
    app.on('window-all-closed', event => event.preventDefault())
  }
}

module.exports = {isTrustedNavigation, validateHubOrigin, windowOptions}

'use strict'

const form = document.getElementById('connection-form')
const originInput = document.getElementById('hub-origin')
const connectButton = document.getElementById('connect-button')
const localButton = document.getElementById('local-button')
const status = document.getElementById('status')

function setStatus(message, kind = '') {
  status.textContent = message
  status.className = `status ${kind}`.trim()
}

async function initialize() {
  try {
    const state = await window.kingsGuardConnection.getState()
    originInput.value = state.origin || ''
    if (state.message) setStatus(state.message, state.message.startsWith('Could not reach') ? 'error' : 'success')
  } catch {
    setStatus('Connection settings could not be loaded. Close this window and reopen it from the KingsGuard tray menu.', 'error')
  }
}

form.addEventListener('submit', async event => {
  event.preventDefault()
  connectButton.disabled = true
  localButton.disabled = true
  setStatus('Checking the hub and opening its dashboard…')
  try {
    const result = await window.kingsGuardConnection.connect(originInput.value)
    setStatus(`Connected to ${result.origin}.`, 'success')
  } catch (error) {
    setStatus(error instanceof Error ? error.message : 'KingsGuard could not connect to this hub.', 'error')
  } finally {
    connectButton.disabled = false
    localButton.disabled = false
  }
})

localButton.addEventListener('click', async () => {
  connectButton.disabled = true
  localButton.disabled = true
  setStatus('Starting this PC’s local monitoring…')
  try {
    await window.kingsGuardConnection.useLocal()
  } catch (error) {
    setStatus(error instanceof Error ? error.message : 'KingsGuard could not start local monitoring.', 'error')
    connectButton.disabled = false
    localButton.disabled = false
  }
})

void initialize()

'use strict'

const {contextBridge, ipcRenderer} = require('electron')

contextBridge.exposeInMainWorld('kingsGuardConnection', Object.freeze({
  getState: () => ipcRenderer.invoke('kingsguard-connection:get-state'),
  connect: origin => ipcRenderer.invoke('kingsguard-connection:connect', origin),
  useLocal: () => ipcRenderer.invoke('kingsguard-connection:use-local')
}))

'use strict'

const {contextBridge} = require('electron')

contextBridge.exposeInMainWorld('kingsGuardDesktop', Object.freeze({desktop: true}))

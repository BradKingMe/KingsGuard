'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const {isTrustedNavigation, validateHubOrigin, windowOptions} = require('../main.cjs')
const {createRestartPolicy} = require('../runtime-recovery.cjs')

test('desktop renderer is isolated and sandboxed', () => {
  const options = windowOptions('C:/KingsGuard/preload.cjs')
  assert.equal(options.webPreferences.contextIsolation, true)
  assert.equal(options.webPreferences.nodeIntegration, false)
  assert.equal(options.webPreferences.sandbox, true)
  assert.equal(options.webPreferences.webSecurity, true)
  assert.equal(options.webPreferences.allowRunningInsecureContent, false)
})

test('navigation stays on this installation local API origin', () => {
  const origin = 'http://127.0.0.1:43123'
  assert.equal(isTrustedNavigation(`${origin}/`, origin), true)
  assert.equal(isTrustedNavigation('https://example.com/', origin), false)
  assert.equal(isTrustedNavigation('http://localhost:43123/', origin), false)
  assert.equal(isTrustedNavigation('http://127.0.0.1:43124/', origin), false)
  assert.equal(isTrustedNavigation('not a URL', origin), false)
})

test('navigation can stay pinned to one verified HTTPS hub origin', () => {
  const origin = 'https://home-hub.example:8443'
  assert.equal(isTrustedNavigation(`${origin}/`, origin), true)
  assert.equal(isTrustedNavigation(`${origin}/incidents`, origin), true)
  assert.equal(isTrustedNavigation('https://other.example:8443/', origin), false)
  assert.equal(isTrustedNavigation('http://home-hub.example:8443/', origin), false)
  assert.equal(isTrustedNavigation('https://user@home-hub.example:8443/', origin), false)
})

test('hub connection accepts only a bare HTTPS origin', () => {
  assert.equal(validateHubOrigin('https://home-hub.example:8443/'), 'https://home-hub.example:8443')
  assert.equal(validateHubOrigin(' https://192.168.1.20:8443 '), 'https://192.168.1.20:8443')
  for (const value of [
    'http://home-hub.example:8443',
    'https://user:password@home-hub.example:8443',
    'https://home-hub.example:8443/dashboard',
    'https://home-hub.example:8443/?token=secret',
    'https://home-hub.example:8443/#settings',
    'file:///C:/Windows'
  ]) assert.throws(() => validateHubOrigin(value), /HTTPS/)
})

test('desktop runtime recovery uses backoff and caps repeated restarts', () => {
  let now = 0
  const policy = createRestartPolicy({clock: () => now, delays: [1000, 3000, 10000], windowMs: 300000})

  assert.equal(policy.nextDelay(), 1000)
  assert.equal(policy.nextDelay(), 3000)
  assert.equal(policy.nextDelay(), 10000)
  assert.equal(policy.nextDelay(), null)
  assert.equal(policy.attemptsInWindow, 3)

  now = 300000
  assert.equal(policy.attemptsInWindow, 0)
  assert.equal(policy.nextDelay(), 1000)
})

test('desktop runtime recovery rejects invalid restart limits', () => {
  assert.throws(() => createRestartPolicy({delays: []}), /non-empty list/)
  assert.throws(() => createRestartPolicy({delays: [1000, -1]}), /non-negative integers/)
  assert.throws(() => createRestartPolicy({windowMs: 0}), /invalid/)
})

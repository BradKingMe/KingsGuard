'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const {resolveSigningPolicy} = require('../build-policy.cjs')

test('local development builds can be unsigned and are not release builds', () => {
  assert.deepEqual(resolveSigningPolicy({}), {
    required: false,
    certificateConfigured: false,
    expectedPublisher: null,
  })
})

test('signed release fails closed when the certificate is absent', () => {
  assert.throws(
    () => resolveSigningPolicy({KINGSGUARD_SIGNED_RELEASE: '1', KINGSGUARD_SIGNING_PUBLISHER: 'CN=KingsGuard Inc'}),
    /WIN_CSC_LINK or CSC_LINK/
  )
})

test('signed release fails closed when the certificate password is absent', () => {
  assert.throws(
    () => resolveSigningPolicy({KINGSGUARD_SIGNED_RELEASE: '1', WIN_CSC_LINK: 'protected-pfx', KINGSGUARD_SIGNING_PUBLISHER: 'CN=KingsGuard Inc'}),
    /WIN_CSC_KEY_PASSWORD or CSC_KEY_PASSWORD/
  )
})

test('signed release fails closed when the expected publisher is absent', () => {
  assert.throws(
    () => resolveSigningPolicy({KINGSGUARD_SIGNED_RELEASE: '1', WIN_CSC_LINK: 'protected-pfx', WIN_CSC_KEY_PASSWORD: 'secret'}),
    /KINGSGUARD_SIGNING_PUBLISHER/
  )
})

test('signed release accepts electron-builder certificate configuration without exposing secrets', () => {
  assert.deepEqual(
    resolveSigningPolicy({
      KINGSGUARD_SIGNED_RELEASE: '1',
      WIN_CSC_LINK: 'protected-pfx',
      WIN_CSC_KEY_PASSWORD: 'not-for-logs',
      KINGSGUARD_SIGNING_PUBLISHER: 'CN=KingsGuard Inc',
    }),
    {required: true, certificateConfigured: true, expectedPublisher: 'CN=KingsGuard Inc'}
  )
})

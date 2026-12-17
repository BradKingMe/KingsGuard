'use strict'

function nonEmpty(value) {
  return typeof value === 'string' && value.trim().length > 0
}

function resolveSigningPolicy(environment = process.env) {
  const required = environment.KINGSGUARD_SIGNED_RELEASE === '1'
  const certificateConfigured = nonEmpty(environment.WIN_CSC_LINK) || nonEmpty(environment.CSC_LINK)
  const passwordConfigured = nonEmpty(environment.WIN_CSC_KEY_PASSWORD) || nonEmpty(environment.CSC_KEY_PASSWORD)
  const expectedPublisher = nonEmpty(environment.KINGSGUARD_SIGNING_PUBLISHER)
    ? environment.KINGSGUARD_SIGNING_PUBLISHER.trim()
    : null

  if (required) {
    const missing = []
    if (!certificateConfigured) missing.push('WIN_CSC_LINK or CSC_LINK')
    if (!passwordConfigured) missing.push('WIN_CSC_KEY_PASSWORD or CSC_KEY_PASSWORD')
    if (!expectedPublisher) missing.push('KINGSGUARD_SIGNING_PUBLISHER')
    if (missing.length) throw new Error(`Signed Windows releases require configuration for: ${missing.join(', ')}.`)
  }

  return {required, certificateConfigured, expectedPublisher}
}

module.exports = {resolveSigningPolicy}

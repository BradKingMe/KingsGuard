'use strict'

const DEFAULT_DELAYS_MS = Object.freeze([1000, 3000, 10000])
const DEFAULT_WINDOW_MS = 5 * 60 * 1000

function createRestartPolicy({clock = () => Number(process.hrtime.bigint() / 1000000n), delays = DEFAULT_DELAYS_MS, windowMs = DEFAULT_WINDOW_MS} = {}) {
  if (!Array.isArray(delays) || delays.length === 0 || delays.some(delay => !Number.isInteger(delay) || delay < 0)) {
    throw new TypeError('Restart delays must be a non-empty list of non-negative integers.')
  }
  if (!Number.isInteger(windowMs) || windowMs < 1 || typeof clock !== 'function') {
    throw new TypeError('Restart window and clock are invalid.')
  }

  const attempts = []
  function prune(now) {
    while (attempts.length && now - attempts[0] >= windowMs) attempts.shift()
  }

  return {
    nextDelay() {
      const now = clock()
      prune(now)
      if (attempts.length >= delays.length) return null
      const delay = delays[attempts.length]
      attempts.push(now)
      return delay
    },
    get attemptsInWindow() {
      prune(clock())
      return attempts.length
    }
  }
}

module.exports = {createRestartPolicy}

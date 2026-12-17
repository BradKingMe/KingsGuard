import {spawnSync} from 'node:child_process'

const [successMarker, executable, ...args] = process.argv.slice(2)
if (!successMarker || !executable) {
  console.error('Usage: node run_gate.mjs SUCCESS_MARKER executable [arguments...]')
  process.exit(2)
}

const result = spawnSync(executable, args, {
  stdio: 'inherit',
  windowsHide: true,
  shell: process.platform === 'win32' && /\.(cmd|bat)$/i.test(executable),
})
if (result.error) {
  console.error(`Gate command could not start: ${result.error.name}`)
  process.exit(1)
}
if (result.status !== 0) process.exit(result.status ?? 1)
console.log(successMarker)

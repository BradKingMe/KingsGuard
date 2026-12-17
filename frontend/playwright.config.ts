import {defineConfig} from '@playwright/test'
import {existsSync} from 'node:fs'
import {randomBytes} from 'node:crypto'
import {resolve} from 'node:path'

const project=resolve(import.meta.dirname,'..')
const password=process.env.SENTINEL_E2E_PASSWORD??randomBytes(32).toString('base64url')
const chromeRoots=[process.env.ProgramFiles,process.env['ProgramFiles(x86)'],process.env.LOCALAPPDATA].filter((root):root is string=>!!root)
const installedChrome=chromeRoots.some(root=>existsSync(resolve(root,'Google/Chrome/Application/chrome.exe')))
if(!existsSync(resolve(project,'.env')))throw new Error('Run scripts/setup.ps1 to create the local environment first.')
process.env.SENTINEL_ADMIN_USERNAME='sentinel-e2e-admin'
process.env.SENTINEL_ADMIN_PASSWORD=password
process.env.SENTINEL_E2E_PASSWORD=password
export default defineConfig({testDir:'./e2e',fullyParallel:false,workers:1,timeout:45000,expect:{timeout:10000},use:{baseURL:'http://127.0.0.1:15173',browserName:'chromium',...(installedChrome?{channel:'chrome' as const}:{}),headless:true,screenshot:'only-on-failure',trace:'retain-on-failure'},webServer:{command:'node ../scripts/e2e-server.mjs',url:'http://127.0.0.1:15173',timeout:90000,reuseExistingServer:false,stdout:'pipe',stderr:'pipe'}})

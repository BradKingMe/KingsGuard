import {test,expect} from '@playwright/test'
import type {Page} from '@playwright/test'

let authClientCounter=700
async function signIn(page:Page){authClientCounter+=1;await page.setExtraHTTPHeaders({'X-Forwarded-For':`192.0.2.${authClientCounter}`});await page.goto('/');await page.getByLabel('Username').fill('sentinel-e2e-admin');await page.getByLabel('Password').fill(process.env.SENTINEL_E2E_PASSWORD!);await page.getByRole('button',{name:/^sign in/i}).click();await expect(page.getByRole('heading',{name:'Your environment, in focus.'})).toBeVisible()}

test('monitoring coverage shows sensor queue and Suricata reader health separately from collector gaps',async({page})=>{
  const now=Date.now()
  await page.route('**/api/assets',async route=>await route.fulfill({json:[
    {id:'endpoint-covered',kind:'endpoint',criticality:'high',authorized:true,protected:false,last_seen:new Date(now).toISOString()},
    {id:'server-stale',kind:'server',criticality:'medium',authorized:true,protected:false,last_seen:new Date(now-240_000).toISOString()},
    {id:'endpoint-uncovered',kind:'endpoint',criticality:'low',authorized:true,protected:false,last_seen:null},
    {id:'home-network-sensor',kind:'network_sensor',criticality:'standard',authorized:true,protected:false,last_seen:new Date(now).toISOString()},
  ]}))
  await page.route('**/api/sensors',async route=>await route.fulfill({json:[
    {id:'sensor-current',asset_ids:['endpoint-covered'],enabled:true,last_seen:new Date(now).toISOString(),status:'online',outbox_events:0,outbox_bytes:0,outbox_capacity_bytes:67_108_864,outbox_batches:0,outbox_error:null,outbox_reported_at:new Date(now).toISOString()},
    {id:'sensor-stale',asset_ids:['server-stale'],enabled:true,last_seen:new Date(now-240_000).toISOString(),status:'stale',outbox_events:12,outbox_bytes:4096,outbox_capacity_bytes:67_108_864,outbox_batches:2,outbox_error:'spool_full',outbox_reported_at:new Date(now-240_000).toISOString()},
    {id:'sensor-source-gap',asset_ids:['home-network-sensor'],enabled:true,last_seen:new Date(now).toISOString(),status:'online',outbox_events:0,outbox_bytes:0,outbox_capacity_bytes:67_108_864,outbox_batches:0,outbox_error:null,outbox_reported_at:new Date(now).toISOString(),source_kind:'suricata_eve',source_status:'degraded',source_records:9,source_events:4,source_unsupported:3,source_rejected:2,source_rotation_gap:true,source_error:'rotation_gap',source_reported_at:new Date(now).toISOString()},
  ]}))
  await page.route('**/api/sensors/local',async route=>await route.fulfill({json:{available:true,reason:null,desktop_mode:true,sensor_service:true,runs:{
    'sensor-current':{sensor_id:'sensor-current',asset_id:'endpoint-covered',status:'running',started_at:new Date(now).toISOString(),channels:['System'],include_firewall_log:false,outbox_events:0,outbox_bytes:0,outbox_capacity_bytes:67_108_864,outbox_batches:0,last_send_error:null,outbox_error:null,exit_code:null},
    'sensor-stale':{sensor_id:'sensor-stale',asset_id:'server-stale',status:'failed',started_at:new Date(now-240_000).toISOString(),channels:['Security'],include_firewall_log:false,exit_code:1},
  }}}))
  await page.route('**/api/network/local',async route=>await route.fulfill({json:{available:true,reason:null,desktop_mode:true,sensor_service:true,interfaces:[{id:'all',name:'All local adapters'}],runs:{
    'sensor-current':{sensor_id:'sensor-current',asset_id:'endpoint-covered',interface_id:'all',interface_name:'All local adapters',status:'running',started_at:new Date(now).toISOString(),packets_seen:100,events_forwarded:8,events_coalesced:3,events_queued:8,frames_dropped:4,events_dropped:1,events_pending_at_stop:0,send_attempts:8,send_failures:1,last_send_error:'request_timeout',reader_queue_depth:0,reader_queue_high_water:null,reader_queue_capacity:null,callback_samples:null,callback_max_us:null,dropped:4,driver_missed:2,error:null,exit_code:null},
  }}}))

  await signIn(page)
  await expect(page.getByRole('heading',{name:'Monitoring coverage'})).toBeVisible()
  const assets=page.getByTestId('coverage-assets')
  await expect(assets).toContainText('2 / 3 assigned')
  await expect(assets).toContainText('1 authorized host without an enabled sensor')
  const sensors=page.getByTestId('coverage-sensors')
  await expect(sensors).toContainText('Needs attention')
  await expect(sensors).toContainText('2 reporting · 1 not reporting · 1 queued backlog · 1 queue errors · 0 queue counters unknown · 1 source warnings · 0 stale source reports · 0 source reports missing')
  const events=page.getByTestId('coverage-events')
  await expect(events).toContainText('Failure reported')
  await expect(events).toContainText('1 active (may be transitioning) · 1 failed')
  const network=page.getByTestId('coverage-network')
  await expect(network).toContainText('Recent gaps reported')
  await expect(network).toContainText('recent runs with reported loss: 1')
  await expect(network).toContainText('recent runs with incomplete counters: 1')
  await expect(page.getByText(/An enabled sensor does not prove every source is configured/)).toBeVisible()
  await page.setViewportSize({width:390,height:844})
  await expect(page.getByRole('heading',{name:'Monitoring coverage'})).toBeVisible()
  const dimensions=await page.evaluate(()=>({width:document.documentElement.clientWidth,scrollWidth:document.documentElement.scrollWidth}))
  expect(dimensions.scrollWidth).toBeLessThanOrEqual(dimensions.width)
})

test('monitoring coverage treats absent sensors and unavailable collectors as unknown',async({page})=>{
  await page.route('**/api/assets',async route=>await route.fulfill({json:[{id:'endpoint-uncovered',kind:'endpoint',criticality:'medium',authorized:true,protected:false,last_seen:null}]}))
  await page.route('**/api/sensors',async route=>await route.fulfill({json:[]}))
  await page.route('**/api/sensors/local',async route=>await route.fulfill({json:{available:false,reason:'Local Windows collection is not available in this deployment.',desktop_mode:false,runs:{}}}))
  await page.route('**/api/network/local',async route=>await route.fulfill({json:{available:false,reason:'Packet Monitor is unavailable in this deployment.',interfaces:[],runs:{}}}))
  await signIn(page)
  await expect(page.getByRole('heading',{name:'Monitoring coverage'})).toBeVisible()
  await expect(page.getByTestId('coverage-assets')).toContainText('0 / 1 assigned')
  await expect(page.getByTestId('coverage-sensors')).toContainText('No sensors configured')
  await expect(page.getByTestId('coverage-events')).toContainText('Unavailable here')
  await expect(page.getByTestId('coverage-network')).toContainText('Unavailable here')
  await expect(page.getByText(/not an all-clear/)).toBeVisible()
  await expect(page.getByText(/No reported loss|No drops reported/)).toHaveCount(0)
})

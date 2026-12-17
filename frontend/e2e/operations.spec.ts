import {test,expect} from '@playwright/test'
import type {Page} from '@playwright/test'

let authClientCounter=0
async function signIn(page:Page){authClientCounter+=1;await page.setExtraHTTPHeaders({'X-Forwarded-For':`192.0.2.${authClientCounter}`});await page.goto('/');await page.getByLabel('Username').fill('sentinel-e2e-admin');await page.getByLabel('Password').fill(process.env.SENTINEL_E2E_PASSWORD!);await page.getByRole('button',{name:/^sign in/i}).click();await expect(page.getByRole('heading',{name:'Your environment, in focus.'})).toBeVisible()}

test('analyst runs a benign control and an evidence-backed credential scenario',async({page})=>{
  await signIn(page)
  await page.getByRole('button',{name:'Simulation lab'}).click()
  await page.getByRole('article').filter({hasText:'Routine workday'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('rule precision')).toBeVisible()
  await expect(page.getByText('0',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'UDP service discovery'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('recon_burst',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'Blocked inbound port probing'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('inbound_blocked_probe',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'Below-threshold inbound noise'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('unexpected rules')).toBeVisible()
  await expect(page.getByText('0',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'Account hop across changing networks'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('account_lateral_movement',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'Multi-stage intrusion'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('multi_stage_behavior',{exact:true})).toBeVisible()
  await page.getByRole('article').filter({hasText:'Password spray'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('password_spray')).toBeVisible()
  await page.getByRole('button',{name:/^Intrusion detection/}).first().click()
  await expect(page.getByRole('heading',{name:'Intrusion detection'})).toBeVisible()
  await page.getByRole('button',{name:'Repeated authentication failures',exact:true}).click()
  await expect(page.getByText('Chronological evidence')).toBeVisible()
  await expect(page.getByText('Password spraying across accounts',{exact:true})).toBeVisible()
  await expect(page.getByText('lab-user-0').first()).toBeVisible()
  await page.getByRole('button',{name:'Investigate evidence'}).click()
  await page.getByRole('tab',{name:'Investigation'}).click()
  await expect(page.getByText('Unverified hypotheses')).toBeVisible()
  await expect(page.getByText(/Attribution: undetermined/)).toBeVisible()
})

test('synthetic Defender remediation failure reaches the detection results',async({page})=>{
  await signIn(page)
  await page.getByRole('button',{name:'Simulation lab'}).click()
  await page.getByRole('article').filter({hasText:'Defender remediation failure'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await expect(page.getByText('edr_remediation_failed',{exact:true})).toBeVisible()
  await expect(page.getByText('100%')).toHaveCount(2)
  await expect(page.getByText('0',{exact:true})).toBeVisible()
})

test('analyst can record a typed simulation request and sees its policy state',async({page})=>{
  await signIn(page)
  await page.getByRole('button',{name:'Simulation lab'}).click()
  await page.getByRole('article').filter({hasText:'Credential access'}).getByRole('button').click()
  await expect(page.getByText('Complete')).toBeVisible({timeout:20000})
  await page.getByRole('button',{name:/^Intrusion detection/}).first().click()
  await page.getByRole('button',{name:'Credential access indicator',exact:true}).click()
  await page.getByLabel('Reason and supporting evidence').fill('Credential event ID verified by the lab sensor.')
  await page.getByRole('button',{name:'Submit for approval'}).click()
  await expect(page.getByText('response.requested')).toHaveCount(0)
  await page.getByRole('button',{name:/^Response center/}).click()
  await expect(page.getByText('simulation',{exact:false}).first()).toBeVisible()
})

test('Defender activity shows scan and protection outcomes without overstating action status',async({page})=>{
  const requests:string[]=[]
  await page.route('**/api/sensors/local',async route=>await route.fulfill({json:{available:true,reason:null,desktop_mode:true,runs:{'defender-e2e':{sensor_id:'defender-e2e',asset_id:'endpoint-e2e',status:'running',started_at:'2026-11-24T12:00:00Z',channels:['Microsoft-Windows-Windows Defender/Operational'],include_firewall_log:false,exit_code:null}}}}))
  await page.route('**/api/events',async route=>await route.fulfill({json:[{id:'defender-event-e2e',seq:1,timestamp:'2026-11-24T12:01:00Z',received_at:'2026-11-24T12:01:00Z',event_type:'edr_alert',source:'edr',host:'endpoint-e2e',user:null,src_ip:null,dst_ip:null,processed:true,simulation:false,payload:{operation:'windows_defender_event_id:1121',outcome:'blocked'}}]}))
  await page.route('**/api/protection/defender',async route=>await route.fulfill({json:{supported:true,available:true,protected:true,reason:null,antivirus_enabled:true,realtime_protection_enabled:true,on_access_protection_enabled:true,behavior_monitor_enabled:true,ioav_protection_enabled:true,running_mode:'Normal',signature_age_days:0,signature_version:'1.2.3.4',signature_updated_at:'2026-11-24T12:00:00Z',quick_scan_started_at:null,quick_scan_finished_at:null,full_scan_started_at:null,full_scan_finished_at:null}}))
  await page.route('**/api/protection/defender/activity',async route=>await route.fulfill({json:{supported:true,available:true,window_days:30,reason:null,events:[
    {record_id:420,event_id:1001,timestamp:'2026-11-25T13:00:00Z',category:'scan',state:'completed',summary:'Defender scan completed',scan_ref:null,scan_type:null},
    {record_id:419,event_id:1116,timestamp:'2026-11-25T12:59:00Z',category:'threat',state:'detected',summary:'Defender reported a threat detection',scan_ref:null,scan_type:null},
    {record_id:418,event_id:5001,timestamp:'2026-11-25T12:58:00Z',category:'protection',state:'realtime_disabled',summary:'Defender real-time protection was disabled',scan_ref:null,scan_type:null}
  ]}}))
  await page.route('**/api/protection/defender/actions',async route=>{requests.push(route.request().postDataJSON().action);await route.fulfill({status:202,json:{status:'requested',action:requests[requests.length-1],requested_at:new Date().toISOString(),message:'Windows accepted the fixed Defender request. KingsGuard can match scan events by time and Defender scan reference when available; a match does not prove this request caused the scan.'}})})
  await signIn(page)
  await page.getByRole('button',{name:'Endpoint protection'}).click()
  await expect(page.getByRole('heading',{name:'Endpoint protection'})).toBeVisible()
  await expect(page.getByText('Microsoft Defender provides real-time prevention')).toBeVisible()
  await expect(page.getByText('Protected',{exact:true})).toBeVisible()
  await expect(page.getByText('1.2.3.4 · 0 days old')).toBeVisible()
  await expect(page.getByText('Collector running')).toBeVisible()
  await expect(page.getByText('windows_defender_event_id:1121')).toBeVisible()
  await expect(page.getByRole('heading',{name:'Recent Defender activity'})).toBeVisible()
  await expect(page.getByText('Defender scan completed')).toBeVisible()
  await expect(page.getByText('Defender reported a threat detection')).toBeVisible()
  await expect(page.getByText('Defender real-time protection was disabled')).toBeVisible()
  await expect(page.getByText('A missing event does not establish that the PC is threat-free.')).toBeVisible()
  page.once('dialog',async dialog=>await dialog.dismiss())
  await page.getByRole('button',{name:'Run quick scan'}).click()
  expect(requests).toEqual([])
  page.once('dialog',async dialog=>await dialog.accept())
  await page.getByRole('button',{name:'Run quick scan'}).click()
  await expect(page.getByRole('status').filter({hasText:'does not prove this request caused the scan'})).toBeVisible()
  expect(requests).toEqual(['quick_scan'])
  page.once('dialog',async dialog=>await dialog.accept())
  await page.getByRole('button',{name:'Update security intelligence'}).click()
  await expect(page.getByRole('status').filter({hasText:'does not prove this request caused the scan'})).toBeVisible()
  expect(requests).toEqual(['quick_scan','update_signatures'])
})

test('Defender scan tracking correlates completion and cancellation and reports ambiguity',async({page})=>{
  let requestCount=0,activityReads=0,requestedAt=''
  const scanEvents:{record_id:number;event_id:number;timestamp:string;category:string;state:string;summary:string;scan_ref:string;scan_type:'quick'}[]=[]
  await page.route('**/api/sensors/local',async route=>await route.fulfill({json:{available:true,reason:null,desktop_mode:true,runs:{}}}))
  await page.route('**/api/events',async route=>await route.fulfill({json:[]}))
  await page.route('**/api/protection/defender',async route=>await route.fulfill({json:{supported:true,available:true,protected:true,reason:null,antivirus_enabled:true,realtime_protection_enabled:true,on_access_protection_enabled:true,behavior_monitor_enabled:true,ioav_protection_enabled:true,running_mode:'Normal',signature_age_days:0,signature_version:'1.2.3.4',signature_updated_at:null,quick_scan_started_at:null,quick_scan_finished_at:null,full_scan_started_at:null,full_scan_finished_at:null}}))
  await page.route('**/api/protection/defender/activity',async route=>{
    if(requestCount&&activityReads===0){
      const startedAt=requestedAt
      scanEvents.unshift({record_id:700+requestCount*10,event_id:1000,timestamp:startedAt,category:'scan',state:'started',summary:'Defender scan started',scan_ref:`ref-${requestCount}`,scan_type:'quick'})
      if(requestCount===3)scanEvents.unshift({record_id:701+requestCount*10,event_id:1000,timestamp:startedAt,category:'scan',state:'started',summary:'Defender scan started',scan_ref:`second-ref-${requestCount}`,scan_type:'quick'})
    } else if(requestCount&&activityReads===1){
      const endedAt=requestedAt
      scanEvents.unshift({record_id:701+requestCount*10,event_id:requestCount===1?1001:1002,timestamp:endedAt,category:'scan',state:requestCount===1?'completed':'cancelled',summary:requestCount===1?'Defender scan completed':'Defender scan was cancelled',scan_ref:`ref-${requestCount}`,scan_type:'quick'})
    }
    if(requestCount)activityReads++
    await route.fulfill({json:{supported:true,available:true,window_days:30,reason:null,events:[...scanEvents]}})
  })
  await page.route('**/api/protection/defender/actions',async route=>{
    requestCount++;activityReads=0;requestedAt=new Date().toISOString()
    await route.fulfill({status:202,json:{status:'requested',action:'quick_scan',requested_at:requestedAt,message:'Windows accepted the fixed Defender request. KingsGuard can match scan events by time and Defender scan reference when available; a match does not prove this request caused the scan.'}})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Endpoint protection'}).click()
  page.once('dialog',async dialog=>await dialog.accept())
  await page.getByRole('button',{name:'Run quick scan'}).click()
  await expect(page.getByRole('status').filter({hasText:'Defender recorded a quick scan starting after the request'})).toBeVisible()
  await page.getByRole('button',{name:'Refresh status'}).click()
  await expect(page.getByRole('status').filter({hasText:'Defender recorded the quick scan as completed'})).toBeVisible()
  await expect(page.getByText('Defender record IDs: 710, 711')).toBeVisible()
  page.once('dialog',async dialog=>await dialog.accept())
  await page.getByRole('button',{name:'Run quick scan'}).click()
  await expect(page.getByRole('status').filter({hasText:'Defender recorded a quick scan starting after the request'})).toBeVisible()
  await page.getByRole('button',{name:'Refresh status'}).click()
  await expect(page.getByRole('status').filter({hasText:'Defender recorded the quick scan as cancelled'})).toBeVisible()
  await expect(page.getByText('Defender record IDs: 720, 721')).toBeVisible()
  page.once('dialog',async dialog=>await dialog.accept())
  await page.getByRole('button',{name:'Run quick scan'}).click()
  await expect(page.getByRole('status').filter({hasText:'Multiple quick scans were recorded'})).toBeVisible()
  await expect(page.getByText('Defender record IDs: 731, 730')).toBeVisible()
})

test('outbox-ui shows bounded backlog and safe error states',async({page})=>{
  let localStatus:'running'|'stopping'|'stopped'|null=null
  await page.route('**/api/sensors/local',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    const runs=localStatus?{'collector-e2e':{sensor_id:'collector-e2e',asset_id:'endpoint-e2e',status:localStatus,started_at:'2026-01-01T00:00:00Z',channels:['Security','System','Microsoft-Windows-Windows Defender/Operational'],include_firewall_log:false,outbox_events:128,outbox_bytes:65536,outbox_capacity_bytes:67108864,outbox_batches:2,last_send_error:'request_timeout',outbox_error:'spool_full',exit_code:null}}:{}
    await route.fulfill({json:{available:true,reason:null,runs}})
  })
  await page.route('**/api/sensors/collector-e2e/local/start',async route=>{
    const body=route.request().postDataJSON()
    expect(body).toMatchObject({channels:['Security','System','Microsoft-Windows-Windows Defender/Operational'],include_firewall_log:false,confirmed_local_asset:true})
    localStatus='running'
    await route.fulfill({status:202,json:{status:'started',run:{sensor_id:'collector-e2e',asset_id:'endpoint-e2e',status:'running',started_at:'2026-01-01T00:00:00Z',channels:['Security','System','Microsoft-Windows-Windows Defender/Operational'],include_firewall_log:false,exit_code:null}}})
  })
  await page.route('**/api/sensors/collector-e2e/local/stop',async route=>{
    localStatus='stopping'
    await route.fulfill({json:{status:'stopping',run:{sensor_id:'collector-e2e',asset_id:'endpoint-e2e',status:'stopping',started_at:'2026-01-01T00:00:00Z',channels:['Security','System','Microsoft-Windows-Windows Defender/Operational'],include_firewall_log:false,exit_code:null}}})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Asset inventory'}).click()
  await page.getByLabel('Asset identifier').fill('endpoint-e2e')
  await page.getByLabel('I authorize this asset').check()
  await page.getByRole('button',{name:'Save asset'}).click()
  await expect(page.getByText('Asset configuration saved')).toBeVisible()

  await page.getByLabel('Sensor identifier').fill('collector-e2e')
  await page.getByLabel('Authorized asset scope').selectOption('endpoint-e2e')
  await page.getByRole('button',{name:'Generate sensor credentials'}).click()
  await expect(page.getByLabel('One-time sensor secret')).toHaveValue(/.{40,}/)
  await expect(page.getByText('Awaiting first check-in')).toBeVisible()
  await expect(page.getByText(/1 total · 0 online · 1 need attention/)).toBeVisible()
  await page.getByRole('button',{name:'Configure & start'}).click()
  await expect(page.getByText('Choose what this computer should collect')).toBeVisible()
  await expect(page.getByLabel('Windows Security log')).toBeChecked()
  await expect(page.getByLabel('Windows System log')).toBeChecked()
  await expect(page.getByLabel('Microsoft Defender Operational log')).toBeChecked()
  await page.getByLabel('I confirm this asset represents this Windows computer and is authorized for monitoring.').check()
  await page.getByRole('button',{name:'Start monitoring'}).click()
  await expect(page.getByText('Collector running')).toBeVisible()
  await expect(page.getByText('Encrypted local outbox: 128 events · 64.0 KiB / 64.0 MiB · 2 batches')).toBeVisible()
  await expect(page.getByText('Delivery retry: request timeout')).toBeVisible()
  await expect(page.getByRole('status').filter({hasText:'Outbox issue: capacity reached; source cursor paused'})).toBeVisible()
  await page.getByRole('button',{name:'Stop collector'}).click()
  await expect(page.getByText('Stopping collector')).toBeVisible()
})

test('fleet-health displays centrally reported remote sensor backlog',async({page})=>{
  const reportTime=new Date().toISOString()
  await page.route('**/api/assets',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:[{id:'remote-endpoint-01',kind:'endpoint',criticality:'standard',authorized:true,protected:false,last_seen:reportTime}]})
  })
  await page.route('**/api/sensors',async route=>{
    if(new URL(route.request().url()).pathname!=='/api/sensors'||route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:[
      {id:'remote-agent-01',asset_ids:['remote-endpoint-01'],enabled:true,last_seen:reportTime,status:'online',outbox_events:2048,outbox_bytes:8388608,outbox_capacity_bytes:67108864,outbox_batches:17,outbox_error:'spool_full',outbox_reported_at:reportTime},
      {id:'remote-agent-02',asset_ids:['remote-endpoint-01'],enabled:true,last_seen:reportTime,status:'online',outbox_events:null,outbox_bytes:null,outbox_capacity_bytes:null,outbox_batches:null,outbox_error:'spool_corrupt',outbox_reported_at:reportTime}
    ]})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Asset inventory'}).click()
  await expect(page.getByText('remote-agent-01')).toBeVisible()
  await expect(page.getByText('2,048 events · 8.0 MiB / 64.0 MiB · 17 batches')).toBeVisible()
  await expect(page.getByText('Outbox issue: capacity reached; collector paused its source cursor')).toBeVisible()
  await expect(page.getByText('Queue counters are unavailable.')).toBeVisible()
  await expect(page.getByText('Outbox issue: stored data could not be authenticated')).toBeVisible()
})

test('sensor connectivity rotates a signed sensor key and issues a one-time sensor-pairing token',async({page})=>{
  let rotationPayload:Record<string,unknown>|null=null
  let pairingMethod=''
  const secret='rotated-one-time-secret-that-is-long-enough-for-a-sensor-key'
  const pairingToken='A'.repeat(43)
  page.on('dialog',dialog=>dialog.accept())
  await page.route('**/api/assets',async route=>await route.fulfill({json:[{id:'endpoint-rotation',kind:'endpoint',criticality:'standard',authorized:true,protected:false,last_seen:null}]}))
  await page.route('**/api/sensors',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:[{id:'sensor-rotation',asset_ids:['endpoint-rotation'],enabled:true,last_seen:null,status:'pending',outbox_events:4,outbox_bytes:1024,outbox_capacity_bytes:67108864,outbox_batches:1,outbox_error:null,outbox_reported_at:null}]})
  })
  await page.route('**/api/sensors/sensor-rotation/rotate-secret',async route=>{
    rotationPayload=route.request().postDataJSON()
    await route.fulfill({json:{sensor_id:'sensor-rotation',secret,invalidates_previous_secret:true,local_collection_stop_requested:true,notice:'Shown once. Update the authorized sensor now; the previous secret is no longer valid.'}})
  })
  await page.route('**/api/sensors/sensor-rotation/pairing-token',async route=>{
    pairingMethod=route.request().method()
    await route.fulfill({status:201,json:{sensor_id:'sensor-rotation',asset_ids:['endpoint-rotation'],token:pairingToken,expires_at:new Date(Date.now()+20*60*1000).toISOString(),notice:'One-time pairing token.'}})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Asset inventory'}).click()
  await expect(page.getByText('sensor-rotation')).toBeVisible()
  await page.getByRole('button',{name:'Rotate key'}).click()
  await expect(page.getByText('Rotation immediately invalidates the current key.')).toBeVisible()
  await page.getByLabel('Reason for rotation').selectOption('owner_change')
  await page.getByLabel('I can update this authorized sensor with its new key now.').check()
  await page.getByRole('button',{name:'Rotate sensor key'}).click()
  await expect.poll(()=>rotationPayload).toEqual({reason:'owner_change',confirmed:true})
  await expect(page.getByLabel('One-time rotated sensor secret')).toHaveValue(secret)
  await expect(page.getByText('Use Configure & start to resume it with the new key.')).toBeVisible()
  await page.getByRole('button',{name:'Dismiss secret'}).click()
  await expect(page.getByLabel('One-time rotated sensor secret')).toHaveCount(0)
  await page.getByRole('button',{name:/Generate pairing token/}).click()
  await expect.poll(()=>pairingMethod).toBe('POST')
  await expect(page.getByLabel('One-time sensor pairing token')).toHaveValue(pairingToken)
  await expect(page.getByText(/expires in 20 minutes and can be used once/)).toBeVisible()
  await page.getByRole('button',{name:'Dismiss token'}).click()
  await expect(page.getByLabel('One-time sensor pairing token')).toHaveCount(0)
})

test('network-sensor assets can be paired from the desktop inventory',async({page})=>{
  const token='N'.repeat(43)
  page.on('dialog',dialog=>dialog.accept())
  await page.route('**/api/assets',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:[{id:'home-network-sensor',kind:'network_sensor',criticality:'standard',authorized:true,protected:false,last_seen:null}]})
  })
  await page.route('**/api/sensors',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:[{id:'suricata-home-01',asset_ids:['home-network-sensor'],enabled:true,last_seen:new Date().toISOString(),status:'online',outbox_events:0,outbox_bytes:0,outbox_capacity_bytes:67108864,outbox_batches:0,outbox_error:null,outbox_reported_at:new Date().toISOString(),source_kind:'suricata_eve',source_status:'healthy',source_records:5,source_events:3,source_unsupported:1,source_rejected:0,source_rotation_gap:false,source_error:null,source_reported_at:new Date().toISOString()}]})
  })
  await page.route('**/api/sensors/suricata-home-01/pairing-token',async route=>{
    await route.fulfill({status:201,json:{sensor_id:'suricata-home-01',asset_ids:['home-network-sensor'],token,expires_at:new Date(Date.now()+20*60*1000).toISOString(),notice:'One-time pairing token.'}})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Asset inventory'}).click()
  await expect(page.getByText('Pair network sensor',{exact:true})).toBeVisible()
  await expect(page.getByText('Reader healthy')).toBeVisible()
  await expect(page.getByText('Since last report: 5 records · 3 events queued · 1 unsupported · 0 rejected')).toBeVisible()
  await expect(page.getByRole('button',{name:'Configure & start'})).toHaveCount(0)
  await page.getByRole('button',{name:/Generate pairing token/}).click()
  await expect(page.getByLabel('One-time sensor pairing token')).toHaveValue(token)
  await expect(page.getByText(/authorized Linux Suricata host/)).toBeVisible()
})

test('organization-profile collects the organization name during first-run setup',async({page})=>{
  let setupPayload:Record<string,unknown>|null=null
  await page.route('**/api/auth/me',async route=>await route.fulfill({status:401,json:{detail:'Authentication required'}}))
  await page.route('**/api/setup/status',async route=>await route.fulfill({json:{setup_required:true}}))
  await page.route('**/api/setup/admin',async route=>{
    setupPayload=route.request().postDataJSON()
    await route.fulfill({status:201,json:{id:'first-admin',username:'admin',role:'admin'}})
  })
  await page.goto('/')
  await expect(page.getByRole('heading',{name:'Set up your workspace'})).toBeVisible()
  await page.getByLabel('Organization name').fill('Northstar Security')
  await page.getByLabel('Administrator username').fill('northstar-admin')
  await page.getByLabel('Password',{exact:true}).fill('a-secure-first-run-password')
  await page.getByLabel('Confirm password').fill('a-secure-first-run-password')
  await page.getByRole('button',{name:'Create workspace'}).click()
  await expect.poll(()=>setupPayload).toEqual({organization_name:'Northstar Security',username:'northstar-admin',password:'a-secure-first-run-password'})
})

test('organization-profile displays and audits an organization rename',async({page})=>{
  let organizationName='Northstar Security'
  await page.route('**/api/organization',async route=>{
    if(route.request().method()==='PATCH')organizationName=route.request().postDataJSON().name
    await route.fulfill({json:{id:'default',name:organizationName,created_at:'2026-01-01T00:00:00Z'}})
  })
  await signIn(page)
  await expect(page.getByText('Northstar Security').first()).toBeVisible()
  await page.getByRole('button',{name:'Organization'}).click()
  await expect(page.getByRole('heading',{name:'Northstar Security'})).toBeVisible()
  await page.getByLabel('Organization name').fill('Northstar Cyber Defense')
  await page.getByRole('button',{name:'Save organization profile'}).click()
  await expect(page.getByText('Organization profile saved')).toBeVisible()
  await expect(page.getByRole('heading',{name:'Northstar Cyber Defense'})).toBeVisible()
  await expect(page.getByText('Single organization per server')).toBeVisible()
})

test('response center enables live firewall only after explicit confirmation',async({page})=>{
  let liveEnabled=false
  await page.route('**/api/overview',async route=>{
    const response=await route.fetch()
    const body=await response.json()
    body.live_firewall_supported=true
    body.live_firewall_enabled=liveEnabled
    body.response_mode=liveEnabled?'live_firewall':'simulation'
    await route.fulfill({response,json:body})
  })
  await page.route('**/api/sensors/local',async route=>{
    const response=await route.fetch()
    const body=await response.json()
    body.desktop_mode=true
    await route.fulfill({response,json:body})
  })
  await page.route('**/api/response/live-firewall',async route=>{
    const body=route.request().postDataJSON()
    expect(body.confirmed).toBe(true)
    expect(body.reason).toContain('authorized local testing')
    liveEnabled=body.enabled
    await route.fulfill({json:{enabled:liveEnabled,mode:liveEnabled?'live_firewall':'simulation'}})
  })
  await signIn(page)
  await page.getByRole('button',{name:/^Response center/}).click()
  await expect(page.getByText('Simulation adapter only')).toBeVisible()
  await expect(page.getByText('Disabled by default')).toBeVisible()
  await page.getByLabel('Change reason').fill('Enable for authorized local testing of response controls.')
  await page.getByLabel('I authorize enabling this local Firewall response option.').check()
  await page.getByRole('button',{name:'Enable live IP blocking'}).click()
  await expect(page.getByRole('status').filter({hasText:'Live public-IP blocking enabled'})).toBeVisible()
  await expect(page.getByText('Live public-IP blocking enabled')).toBeVisible()
  await expect(page.getByText(/does not block automatically/i)).toBeVisible()
})

test('firewall verification confirms installed rules and rollback',async({page})=>{
  let actionStatus='requested'
  let verificationCount=0
  const makeAction=()=>({
    id:'firewall-verification-e2e',incident_id:'incident-verification-e2e',action_type:'block_ip',target:'8.8.8.8',status:actionStatus,
    requested_by:'original-analyst',approvals:[{actor:'responder-one',role:'responder',at:'2026-11-25T12:00:00Z'},{actor:'admin-one',role:'admin',at:'2026-11-25T12:01:00Z'}],
    expires_at:'2026-11-25T12:30:00Z',executed_at:'2026-11-25T12:01:00Z',mode:'live',reason:'Authorized verification flow test',
    result:actionStatus==='rollback_requested'?{adapter:'windows_firewall',message:'Windows accepted fixed rollback request.'}:actionStatus==='rules_verified'?{
      adapter:'windows_firewall',verification:{state:'rules_verified',inbound_rule:'verified',outbound_rule:'verified',expiry_task:'verified',scope:'Local rule configuration only.'}
    }:actionStatus==='rolled_back'?{
      adapter:'windows_firewall',verification:{state:'clear',inbound_rule:'missing',outbound_rule:'missing',expiry_task:'missing',scope:'Local rule configuration only.'},
      rollback_verification:'Both KingsGuard rules and the scheduled task are absent.'
    }:{adapter:'windows_firewall',message:'Windows accepted the fixed Firewall request; state is unverified.'}
  })
  await page.route('**/api/overview',async route=>{
    const response=await route.fetch()
    const body=await response.json()
    body.response_mode='live_firewall'
    body.live_firewall_enabled=true
    body.live_firewall_supported=true
    await route.fulfill({response,json:body})
  })
  await page.route('**/api/sensors/local',async route=>{
    const response=await route.fetch()
    const body=await response.json()
    body.desktop_mode=true
    await route.fulfill({response,json:body})
  })
  await page.route('**/api/actions',async route=>{
    if(route.request().method()==='GET')return route.fulfill({json:[makeAction()]})
    return route.continue()
  })
  await page.route('**/api/actions/firewall-verification-e2e/verify',async route=>{
    expect(route.request().method()).toBe('POST')
    verificationCount++
    actionStatus=verificationCount===1?'rules_verified':'rolled_back'
    await route.fulfill({json:makeAction()})
  })
  await page.route('**/api/actions/firewall-verification-e2e/rollback',async route=>{
    expect(route.request().method()).toBe('POST')
    actionStatus='rollback_requested'
    await route.fulfill({json:makeAction()})
  })

  await signIn(page)
  await page.getByRole('button',{name:/^Response center/}).click()
  await page.getByRole('button',{name:'Verify Windows state'}).click()
  await expect(page.getByText(/inbound and outbound rules and scheduled expiry task match/i)).toBeVisible()
  await expect(page.getByText(/not end-to-end traffic blocking/i)).toBeVisible()
  await page.getByRole('button',{name:'Request rollback'}).click()
  await expect(page.getByText('rollback requested',{exact:true})).toBeVisible()
  await page.getByRole('button',{name:'Verify Windows state'}).click()
  await expect(page.getByText(/Removal verified: both rules and the scheduled task are absent/i)).toBeVisible()
  await expect(page.getByText('rolled back',{exact:true})).toBeVisible()
  expect(verificationCount).toBe(2)
})

test('admin controls passive network metadata capture without launching a real collector',async({page})=>{
  let networkStatus:'running'|'stopping'|null=null
  const makeRun=(status:'starting'|'running'|'stopping')=>({sensor_id:'network-e2e',asset_id:'endpoint-network-e2e',interface_id:'all',interface_name:'All local adapters on this Windows PC',status,started_at:'2026-01-01T00:00:00Z',packets_seen:24,events_forwarded:4,events_coalesced:17,events_queued:10,frames_dropped:3,events_dropped:2,events_pending_at_stop:2,send_attempts:5,send_failures:1,last_send_error:'http_status_503',reader_queue_depth:7,reader_queue_high_water:19,reader_queue_capacity:10000,callback_samples:3,callback_max_us:42,dropped:0,driver_missed:0,error:null,exit_code:null})
  const eventTime='2026-01-01T00:00:05Z'
  await page.route('**/api/events',async route=>await route.fulfill({json:[
    {id:'event-syn',seq:2,timestamp:eventTime,received_at:eventTime,event_type:'network_connection',source:'network',host:'endpoint-network-e2e',user:null,src_ip:'192.0.2.10',dst_ip:'198.51.100.20',processed:true,simulation:false,payload:{src_port:51000,dst_port:443,service:'tcp',operation:'tcp_syn'}},
    {id:'event-tls',seq:1,timestamp:'2026-01-01T00:00:06Z',received_at:eventTime,event_type:'network_connection',source:'network',host:'endpoint-network-e2e',user:null,src_ip:'192.0.2.10',dst_ip:'198.51.100.20',processed:true,simulation:false,payload:{src_port:51000,dst_port:443,service:'tls',operation:'tls_client_hello',domain:'example.test'}}
  ]}))
  await page.route('**/api/network/local',async route=>{
    if(route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:{available:true,reason:null,desktop_mode:true,sensor_service:true,interfaces:[{id:'all',name:'All local adapters on this Windows PC'}],runs:networkStatus?{'network-e2e':makeRun(networkStatus)}:{}}})
  })
  await page.route('**/api/network/local/start',async route=>{
    expect(route.request().postDataJSON()).toMatchObject({sensor_id:'network-e2e',interface_id:'all',confirmed_authorized_network:true,auto_start_on_login:true})
    networkStatus='running'
    await route.fulfill({status:202,json:{status:'starting',run:makeRun('starting')}})
  })
  await page.route('**/api/network/local/network-e2e/stop',async route=>{
    networkStatus='stopping'
    await route.fulfill({json:{status:'stopping',run:makeRun('stopping')}})
  })
  await signIn(page)
  await page.getByRole('button',{name:'Asset inventory'}).click()
  await page.getByLabel('Asset identifier').fill('endpoint-network-e2e')
  await page.getByLabel('I authorize this asset').check()
  await page.getByRole('button',{name:'Save asset'}).click()
  await expect(page.getByText('Asset configuration saved')).toBeVisible()
  await page.getByLabel('Sensor identifier').fill('network-e2e')
  await page.getByLabel('Authorized asset scope').selectOption('endpoint-network-e2e')
  await page.getByRole('button',{name:'Generate sensor credentials'}).click()
  await expect(page.getByLabel('One-time sensor secret')).toHaveValue(/.{40,}/)

  await page.getByRole('button',{name:'Network monitor'}).click()
  await expect(page.getByText('Passive inspection only')).toBeVisible()
  await expect(page.getByRole('heading',{name:'Traffic summaries'})).toBeVisible()
  await expect(page.getByText('2 observations')).toBeVisible()
  await expect(page.getByRole('cell',{name:'example.test',exact:true})).toBeVisible()
  await page.getByLabel('Capture interface').selectOption('all')
  await page.getByLabel('Network capture sensor').selectOption('network-e2e')
  await expect(page.getByLabel('Restart this capture when KingsGuard starts at Windows sign-in.')).not.toBeChecked()
  await page.getByLabel('I am authorized to passively capture traffic visible on this selected interface.').check()
  await page.getByLabel('Restart this capture when KingsGuard starts at Windows sign-in.').check()
  await page.getByRole('button',{name:'Start packet monitoring'}).click()
  await expect(page.getByText('running',{exact:true})).toBeVisible()
  await expect(page.getByText('24')).toBeVisible()
  await expect(page.getByText('frames analyzed')).toBeVisible()
  await expect(page.getByText('17')).toBeVisible()
  await expect(page.getByText('repeat observations combined')).toBeVisible()
  await expect(page.getByText('reader queue depth')).toBeVisible()
  await expect(page.getByText('queue high water / capacity')).toBeVisible()
  await expect(page.getByText('19 / 10,000')).toBeVisible()
  await expect(page.getByText('callback max · 3 samples (µs)')).toBeVisible()
  await expect(page.getByText('42')).toBeVisible()
  await expect(page.getByText('frames dropped')).toBeVisible()
  await expect(page.getByText('send failures / attempts')).toBeVisible()
  await page.getByRole('button',{name:'Copy diagnostics'}).click()
  await page.getByText('Review copied snapshot').click()
  const diagnostics=await page.locator('.diagnostic-snapshot pre').textContent()
  expect(diagnostics??'').toContain('Reader queue peak / capacity: 19 / 10,000')
  expect(diagnostics??'').toContain('Callback timing: 42 µs (3 samples; one in 256 callbacks sampled)')
  expect(diagnostics??'').toContain('Events queued: 10')
  expect(diagnostics??'').toContain('Frames dropped: 3')
  expect(diagnostics??'').toContain('Events pending at stop: 2')
  expect(diagnostics??'').toContain('Send attempts / failures: 5 / 1')
  expect(diagnostics??'').toContain('Last send error: http_status_503')
  expect(diagnostics??'').toContain('Diagnostics version: reported')
  expect(diagnostics??'').toContain('Packet contents are not included.')
  expect(diagnostics??'').not.toContain('198.51.100.20')
  await page.getByRole('button',{name:'Stop capture'}).click()
  await expect(page.getByText('stopping',{exact:true})).toBeVisible()
})

test('admin completes local packet capture setup from the empty sensor state',async({page})=>{
  let assets:{id:string;kind:string;criticality:string;authorized:boolean;protected:boolean;last_seen:null}[]=[]
  let sensors:{id:string;asset_ids:string[];enabled:boolean;last_seen:null;status:'pending'}[]=[]
  let networkStatus:'running'|'stopping'|'stopped'|'failed'|null=null
  let droppedFrames=0
  let callbackDiagnostic:string|null=null
  const localAsset={id:'local-windows-pc',kind:'endpoint',criticality:'standard',authorized:true,protected:false,last_seen:null}
  const localSensor={id:'local-pktmon',asset_ids:['local-windows-pc'],enabled:true,last_seen:null,status:'pending' as const}
  const makeRun=(status:'starting'|'running'|'stopping'|'stopped'|'failed')=>({sensor_id:'local-pktmon',asset_id:'local-windows-pc',interface_id:'all',interface_name:'All local adapters on this Windows PC',status,started_at:'2026-01-01T00:00:00Z',packets_seen:0,events_forwarded:0,dropped:droppedFrames,error:callbackDiagnostic,exit_code:null})
  await page.route('**/api/assets',async route=>{
    if(new URL(route.request().url()).pathname!=='/api/assets'||route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:assets})
  })
  await page.route('**/api/sensors',async route=>{
    if(new URL(route.request().url()).pathname!=='/api/sensors'||route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:sensors})
  })
  await page.route('**/api/network/local',async route=>{
    if(new URL(route.request().url()).pathname!=='/api/network/local'||route.request().method()!=='GET')return route.continue()
    await route.fulfill({json:{available:true,reason:null,interfaces:[{id:'all',name:'All local adapters on this Windows PC'}],runs:networkStatus?{'local-pktmon':makeRun(networkStatus)}:{}}})
  })
  await page.route('**/api/network/local/enroll',async route=>{
    expect(route.request().postDataJSON()).toEqual({confirmed_local_asset:true})
    assets=[localAsset]
    sensors=[localSensor]
    await route.fulfill({json:{status:'ready',asset_id:localAsset.id,sensor_id:localSensor.id,created:true}})
  })
  await page.route('**/api/network/local/start',async route=>{
    expect(route.request().postDataJSON()).toMatchObject({sensor_id:'local-pktmon',interface_id:'all',confirmed_authorized_network:true})
    networkStatus='failed'
    droppedFrames=127991
    callbackDiagnostic='Packet Monitor stopped because its bounded reader queue overflowed. Capture callback did not process 127991 frames: 127991 collector packet queue overflow'
    await route.fulfill({status:202,json:{status:'starting',run:makeRun('starting')}})
  })
  await page.route('**/api/network/local/local-pktmon/stop',async route=>{
    networkStatus='stopped'
    await route.fulfill({json:{status:'stopped',run:makeRun('stopped')}})
  })

  await signIn(page)
  await page.getByRole('button',{name:'Network monitor'}).click()
  await expect(page.getByText('No local capture sensor is set up yet.')).toBeVisible()
  await expect(page.getByRole('button',{name:'Start packet monitoring'})).toBeDisabled()
  await page.getByLabel('I authorize this Windows PC as an endpoint monitored by KingsGuard.').check()
  await page.getByRole('button',{name:/Set up this PC/}).click()
  await expect(page.getByText('This PC is ready for packet monitoring')).toBeVisible()
  await expect(page.getByLabel('Network capture sensor')).toHaveValue('local-pktmon')
  await page.getByLabel('I am authorized to passively capture traffic visible on this selected interface.').check()
  await page.getByRole('button',{name:'Start packet monitoring'}).click()
  await expect(page.getByText('failed',{exact:true})).toBeVisible()
  await expect(page.getByText(/KingsGuard recorded 127,991 collector drops/)).toBeVisible()
  await expect(page.getByText(callbackDiagnostic!)).toBeVisible()
  await expect(page.getByText(/This run came from an API that did not report capture diagnostics/)).toBeVisible()
  await expect(page.getByText(/Windows missed count was not reported/)).toBeVisible()
  await expect(page.locator('.network-counts')).toContainText('not reported')
  await page.getByRole('button',{name:'Copy diagnostics'}).click()
  await page.getByText('Review copied snapshot').click()
  const legacyDiagnostics=await page.locator('.diagnostic-snapshot pre').textContent()
  expect(legacyDiagnostics??'').toContain('Reader queue peak / capacity: not reported')
  expect(legacyDiagnostics??'').toContain('Callback timing: not reported')
  expect(legacyDiagnostics??'').toContain('Windows missed: not reported')
  expect(legacyDiagnostics??'').toContain('Events queued: not reported')
  expect(legacyDiagnostics??'').toContain('Last send error: not reported')
  expect(legacyDiagnostics??'').toContain('Diagnostics version: not reported')
  await expect(page.getByRole('button',{name:'Stop capture'})).toHaveCount(0)
})

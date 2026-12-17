import type {Asset, LocalRuntime, NetworkRun, NetworkRuntime, Sensor} from './api'

const ACTIVE_STATES = new Set(['starting','running','stopping'])
const OUTBOX_STALE_AFTER_MS = 180_000
const hasReportedLoss = (run:NetworkRun) => [run.frames_dropped,run.dropped,run.driver_missed,run.events_dropped,run.send_failures].some(value=>typeof value==='number'&&value>0)
const hasIncompleteDiagnostics = (run:NetworkRun) => run.reader_queue_capacity==null||run.callback_samples==null||run.driver_missed==null

export type MonitoringCoverage = {
  authorizedAssets:number
  assetsWithEnabledSensor:number
  enabledSensors:number
  reportingSensors:number
  notReportingSensors:number
  outboxBacklogSensors:number
  outboxErrorSensors:number
  outboxUnknownSensors:number
  staleOutboxReports:number
  sourceHealthIssues:number
  sourceHealthUnknown:number
  staleSourceReports:number
  eventCollectorsRunning:number
  eventCollectorsFailed:number
  eventCollectorsUnavailable:boolean
  packetCapturesRunning:number
  packetCapturesFailed:number
  packetCapturesUnavailable:boolean
  recentCaptureRuns:number
  captureRunsWithLoss:number
  captureRunsWithIncompleteDiagnostics:number
  activeCaptureRunsWithIncompleteDiagnostics:number
  latestCapture:NetworkRun|undefined
}

export function summarizeMonitoringCoverage(
  assets:Asset[],
  sensors:Sensor[],
  localRuntime:LocalRuntime,
  networkRuntime:NetworkRuntime,
  now=Date.now(),
):MonitoringCoverage {
  const authorizedAssets=assets.filter(asset=>asset.authorized&&['endpoint','server'].includes(asset.kind))
  const enabledSensors=sensors.filter(sensor=>sensor.enabled)
  const networkSensorAssetIds=new Set(assets.filter(asset=>asset.kind==='network_sensor').map(asset=>asset.id))
  const networkSensors=enabledSensors.filter(sensor=>sensor.source_kind==='suricata_eve'||sensor.asset_ids.some(id=>networkSensorAssetIds.has(id)))
  const enabledAssetIds=new Set(enabledSensors.flatMap(sensor=>sensor.asset_ids))
  const eventRuns=Object.values(localRuntime.runs)
  const allCaptureRuns=Object.values(networkRuntime.runs)
  const captureRuns=[...allCaptureRuns].sort((a,b)=>b.started_at.localeCompare(a.started_at)).slice(0,3)
  return {
    authorizedAssets:authorizedAssets.length,
    assetsWithEnabledSensor:authorizedAssets.filter(asset=>enabledAssetIds.has(asset.id)).length,
    enabledSensors:enabledSensors.length,
    reportingSensors:enabledSensors.filter(sensor=>sensor.status==='online').length,
    notReportingSensors:enabledSensors.filter(sensor=>sensor.status!=='online').length,
    outboxBacklogSensors:enabledSensors.filter(sensor=>(sensor.outbox_events??0)>0).length,
    outboxErrorSensors:enabledSensors.filter(sensor=>sensor.outbox_error!=null).length,
    outboxUnknownSensors:enabledSensors.filter(sensor=>sensor.outbox_events==null).length,
    staleOutboxReports:enabledSensors.filter(sensor=>!!sensor.outbox_reported_at&&now-Date.parse(sensor.outbox_reported_at)>OUTBOX_STALE_AFTER_MS).length,
    sourceHealthIssues:networkSensors.filter(sensor=>sensor.source_kind==='suricata_eve'&&(sensor.source_status==='degraded'||sensor.source_error!=null||sensor.source_rotation_gap===true)).length,
    sourceHealthUnknown:networkSensors.filter(sensor=>sensor.source_kind!=='suricata_eve').length,
    staleSourceReports:networkSensors.filter(sensor=>!!sensor.source_reported_at&&now-Date.parse(sensor.source_reported_at)>OUTBOX_STALE_AFTER_MS).length,
    eventCollectorsRunning:eventRuns.filter(run=>ACTIVE_STATES.has(run.status)).length,
    eventCollectorsFailed:eventRuns.filter(run=>run.status==='failed').length,
    eventCollectorsUnavailable:!localRuntime.available,
    packetCapturesRunning:allCaptureRuns.filter(run=>ACTIVE_STATES.has(run.status)).length,
    packetCapturesFailed:allCaptureRuns.filter(run=>run.status==='failed').length,
    packetCapturesUnavailable:!networkRuntime.available,
    recentCaptureRuns:captureRuns.length,
    captureRunsWithLoss:captureRuns.filter(hasReportedLoss).length,
    captureRunsWithIncompleteDiagnostics:captureRuns.filter(hasIncompleteDiagnostics).length,
    activeCaptureRunsWithIncompleteDiagnostics:allCaptureRuns.filter(run=>ACTIVE_STATES.has(run.status)&&hasIncompleteDiagnostics(run)).length,
    latestCapture:captureRuns[0],
  }
}

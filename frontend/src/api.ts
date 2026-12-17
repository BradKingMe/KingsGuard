let bearer = ''
export function setBearer(value: string) { bearer = value }
export function hasBearer() { return !!bearer }
export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, { method, credentials: 'same-origin', headers: {
    'Content-Type': 'application/json', 'X-Sentinel-Request': '1', ...(bearer ? {Authorization: `Bearer ${bearer}`} : {})
  }, body: body === undefined ? undefined : JSON.stringify(body) })
  if (!response.ok) {
    const error = await response.json().catch(() => ({detail: 'The service could not complete this request.'}))
    throw new Error(typeof error.detail === 'string' ? error.detail : 'Some fields are invalid. Check the values and try again.')
  }
  return response.json() as Promise<T>
}
export type User = {id: string; username: string; role: string}
export type Organization = {id:string;name:string;created_at:string}
export type Event = {id:string; seq:number; timestamp:string; received_at:string; event_type:string; source:string; host:string; user:string|null; src_ip:string|null; dst_ip:string|null; processed:boolean; simulation:boolean; payload:Record<string, unknown>}
export type Incident = {id:string; title:string; severity:string; status:string; created_at:string; updated_at:string; correlation_key:string; automation_score:number; automation_features:{feature:string;points:number;detail:string}[]; simulation:boolean}
export type Alert = {id:string;rule_id:string;title:string;severity:string;confidence:number;technique:string;explanation:string;evidence_ids:string[]}
export type Claim = {statement:string;evidence:{event_id:string;timestamp:string}[]}
export type Report = {summary:string;observations:Claim[];inferences:Claim[];hypotheses:string[];benign_explanations:string[];missing_evidence:string[];next_steps:string[];confidence:number;impact:string;attribution:string}
export type Investigation = {id:string;incident_id:string;created_at:string;provider:string;model:string;status:string;duration_ms:number;report:Report}
export type Detail = Incident & {alerts:Alert[];events:Event[];investigations:Investigation[];feedback:{id:string;verdict:string;note:string}[];intelligence:Indicator[]}
export type Asset = {id:string;kind:string;criticality:string;authorized:boolean;protected:boolean;last_seen:string|null}
export type Sensor = {id:string;asset_ids:string[];enabled:boolean;last_seen:string|null;status:'pending'|'online'|'stale'|'revoked';outbox_events:number|null;outbox_bytes:number|null;outbox_capacity_bytes:number|null;outbox_batches:number|null;outbox_error:'spool_full'|'spool_corrupt'|'spool_error'|null;outbox_reported_at:string|null;source_kind?:'suricata_eve'|null;source_status?:'healthy'|'degraded'|null;source_records?:number|null;source_events?:number|null;source_unsupported?:number|null;source_rejected?:number|null;source_rotation_gap?:boolean|null;source_error?:'source_unavailable'|'cursor_error'|'source_state_error'|'rotation_gap'|'records_rejected'|'outbox_error'|null;source_reported_at?:string|null}
export type SensorRotation = {sensor_id:string;secret:string;invalidates_previous_secret:true;local_collection_stop_requested:boolean;notice:string}
export type SensorPairingToken = {sensor_id:string;asset_ids:string[];token:string;expires_at:string;notice:string}
export type LocalRun = {sensor_id:string;asset_id:string;status:'starting'|'running'|'stopping'|'stopped'|'failed';started_at:string;channels:string[];include_firewall_log:boolean;outbox_events?:number|null;outbox_bytes?:number|null;outbox_capacity_bytes?:number|null;outbox_batches?:number|null;last_send_error?:string|null;outbox_error?:'spool_full'|'spool_corrupt'|'spool_error'|null;exit_code:number|null}
export type LocalRuntime = {available:boolean;reason:string|null;desktop_mode?:boolean;runs:Record<string,LocalRun>}
export type NetworkInterface = {id:string;name:string}
export type NetworkRun = {sensor_id:string;asset_id:string;interface_id:string;interface_name:string;status:'starting'|'running'|'stopping'|'stopped'|'failed';started_at:string;packets_seen:number|null;events_forwarded:number|null;events_coalesced?:number|null;events_queued?:number|null;frames_dropped?:number|null;events_dropped?:number|null;events_pending_at_stop?:number|null;send_attempts?:number|null;send_failures?:number|null;last_send_error?:string|null;reader_queue_depth?:number|null;reader_queue_high_water?:number|null;reader_queue_capacity?:number|null;callback_samples?:number|null;callback_max_us?:number|null;dropped:number|null;driver_missed?:number|null;error:string|null;exit_code:number|null}
export type NetworkRuntime = {available:boolean;reason:string|null;desktop_mode?:boolean;sensor_service?:boolean;interfaces:NetworkInterface[];runs:Record<string,NetworkRun>}
export type FirewallVerification = {state:'rules_verified'|'clear'|'partial';inbound_rule:string;outbound_rule:string;expiry_task:string;scope:string}
export type Action = {id:string;incident_id:string;action_type:string;target:string;status:string;requested_by:string;approvals:{actor:string;role:string;at:string}[];expires_at:string;executed_at:string|null;mode:string;reason:string;result:Record<string,unknown>&{message?:unknown;rollback_verification?:string;verification?:FirewallVerification}}
export type Rule = {id:string;title:string;severity:string;technique:string;description:string;threshold:number|null;enabled:boolean;version:number;window_seconds:number}
export type Overview = {active_incidents:number;critical_alerts:number;assets:number;events:number;queue_depth:number;pending_actions:number;trend:number[];worker:{healthy:boolean;last_heartbeat:string|null};emergency_stop:boolean;response_mode:string;live_firewall_enabled:boolean;live_firewall_supported:boolean}
export type Agent = {provider:string;model:string;external_data_allowed:boolean;timeout_seconds:number;max_tokens:number;daily_request_budget:number;permissions:string[];tools:string[];response_authority:string;investigations:Investigation[]}
export type Scenario = {id:string;name:string;description:string;expected:string[]}
export type Run = {complete:boolean;scenario:string;events:number;detected:string[];expected:string[];precision:number;recall:number;false_positives:number;missed_rules:string[];time_to_detection_ms:number|null;measurement:string}
export type Indicator = {id:string;kind:string;value:string;source:string;confidence:number;expires_at:string;allowlisted:boolean}
export type Audit = {verification:{valid:boolean;checked:number};entries:{seq:number;timestamp:string;actor:string;operation:string;detail:Record<string,unknown>;hash:string}[]}
export type DefenderStatus = {supported:boolean;available:boolean;reason:string|null;protected?:boolean|null;antivirus_enabled?:boolean|null;realtime_protection_enabled?:boolean|null;on_access_protection_enabled?:boolean|null;behavior_monitor_enabled?:boolean|null;ioav_protection_enabled?:boolean|null;running_mode?:string|null;signature_age_days?:number|null;signature_version?:string|null;signature_updated_at?:string|null;quick_scan_started_at?:string|null;quick_scan_finished_at?:string|null;full_scan_started_at?:string|null;full_scan_finished_at?:string|null}
export type DefenderActivity = {supported:boolean;available:boolean;window_days:number;reason:string|null;events:{record_id:number;event_id:number;timestamp:string;category:string;state:string;summary:string;scan_ref:string|null;scan_type:'quick'|'full'|'other'|null}[]}

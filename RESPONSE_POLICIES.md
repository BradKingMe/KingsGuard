# Response policies

## Effective policy

Response actions are **simulation-only by default**. The installed Windows desktop has one optional live adapter: a temporary block for one globally routable IP through Windows Defender Firewall. An administrator must enable it in the Response Center. No alert or AI conclusion automatically triggers a block. The backend still validates target authorization, event evidence, incident state, approvals, expiry, emergency stop, rate limits and blast radius. There is no generic HTTP, URL, shell, IaC or model tool path for taking action.

The separate Windows Defender page exposes two fixed local requests—quick scan and security-intelligence update—with KingsGuard admin authorization, explicit UI confirmation, Windows UAC, local-desktop restriction, rate limiting and audit records. Defender remains responsible for real-time file and process prevention. The new Firewall adapter is separate from Defender and only blocks one public IP at a time.

| Action | Scope | Approval | Rollback |
|---|---|---|---|
| Increase monitoring | Explicitly enrolled endpoint | One reviewer | Simulation expires within 1–240 min |
| Retrieve additional logs | Explicitly enrolled endpoint | One reviewer | Simulation expires within 1–240 min |
| Enrich IP | Evidence-linked, explicitly enrolled target | One reviewer | Expires; enrichment is read-only |
| Inspect authentication | Evidence-linked, explicitly enrolled target | One reviewer | Expires; simulation only |
| Generate report | Incident | One reviewer | Report record retained |
| Block public IP | Explicitly authorized IP asset present in incident evidence; optional Windows desktop Firewall adapter | Two independent approvers including an administrator; requester cannot self-approve; separate responder click and Windows UAC | Persistent inbound and outbound rules have a SYSTEM scheduled removal at the requested 1–240 minute expiry. A responder can request earlier removal through UAC. Verify the rules and task in Windows. |
| Revoke sessions / quarantine endpoint / restrict account | Incident-linked, correctly typed authorized target | A different responder approves; requester cannot self-approve | Simulated state only |
| Disable account / isolate network | Evidence-linked, authorized, noncritical and unprotected target | Two different approvals, including an administrator; requester cannot approve | Simulated state only |

Every action request requires an existing incident, supporting reason, target found in incident event fields, active authorized asset record, compatible asset/action type, non-expired window and inactive emergency stop. Live blocking rejects private, reserved, loopback, multicast and non-IP targets. Any protected or critical asset fails closed for containment. Submitter limit: 20 requests per hour. Execution limit: three action executions per minute; maximum blast scope: five distinct active targets. Request expiry is bounded to 240 minutes. Worker expiry housekeeping is transactional. The emergency stop is administrator-controlled, persisted and HMAC audited. Rollback remains available when the stop is active.

## Operator workflow

1. Review evidence and the incident timeline. Confirm organization authorization and criticality in the independent inventory process.
2. Propose a bounded typed action with a concrete reason, incident and evidence-linked target. Request becomes pending.
3. A separately signed-in responder reviews the target and approval record; protected targets and self-approval are rejected. Live IP blocks and other high-impact actions require a second independent administrator approval.
4. For an enabled live IP block, a responder explicitly requests execution and confirms Windows UAC. Windows installs two narrowly named Firewall rules and a SYSTEM scheduled task to remove them at the action's absolute expiry. If the operator leaves the UAC prompt open past expiry, the fixed script exits without creating rules.
5. Use **Verify Windows state** to read back the exact inbound/outbound rule properties and the SYSTEM task's rollback action and expiry. A matching readback confirms local policy configuration only; it cannot prove that packets are blocked end to end through other Windows policy layers. If readback is partial or unexpected, review it and request rollback. After rollback, verify that both rules and the task are absent. All other containment actions remain simulated.

## Future real adapters

Do not enable automatic response or set a generic `mode=live`. Each additional adapter must be reviewed independently for service identity, exact remote resource authorization and ownership, immutable explicit action mapping, request authenticity, retries/idempotency, API rate caps, bounded batch/scope, stale evidence, target criticality, secondary approval, emergency-stop integration, TTL enforcement at the remote service, compensating action, read-after-write verification, partial failures, timeout uncertainty, audit and tamper-evident correlation IDs. Run it in an isolated sandbox against verified mock/dedicated test accounts, publish failures/rollback behavior, obtain organization change authorization, and exercise its own stop/backup/recovery path before any production use.

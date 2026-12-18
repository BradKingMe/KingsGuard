# Testing and measured limits

## Automated verification

The backend integration suite builds a fresh SQLite schema per test, inserts only named local test users, calls the real FastAPI app and exercises the same durable worker. It tests all eight synthetic cases and exact expected rule sets, the benign zero-alert control, persistent queue reprocessing after a detector failure, signed scoped sensor ingestion and nonce replay, strict roles, CSRF/origin checks, security headers, audit redaction and tampering, offline citation references, explainable automation scoring, protected/unowned/live action rejection, independent approvals and simulated rollback. Suricata adapter tests cover allowlisted EVE alert/DNS/TLS normalization, omission of payload and unrelated protocol fields, oversized/malformed input rejection, stable IDs, sensor-priority rules, exact signed API acknowledgement and evidence-linked incident creation. Continuous Linux sensor tests cover initial baselining, complete and partial lines, UTF-8 rejection, oversized-record discard, renamed-file draining, cursor preservation when the outbox is full, Fernet-encrypted event retention through a hub outage, retry after recovery, HTTPS pairing, exact asset scope and bounded source-health heartbeats. Backend tests verify source-health authorization, schema limits, inventory reporting, migration columns and metric reset on key rotation. Source-health tests verify heartbeat-window aggregation, persistence across restarts, corrupt-state reporting and retention until acknowledgement. Desktop E2E verifies that the inventory shows report-window counters for a paired network sensor. These tests use synthetic records and temporary files, and do not run Suricata or capture network traffic. Windows-sensor tests cover allowlisted Event Log and firewall normalization, command-line privacy defaults, signing, HTTPS enforcement, durable cursor retries, event-log and firewall-file resets, partial firewall lines, signed firewall ingestion, admin/local-only click-to-run authorization, fixed runner arguments, secret exclusion from argv and parent-pipe shutdown. Packet-monitor tests use synthetic Ethernet/IP/DNS/TLS frames and a fake Packet Monitor API to check the 512-byte bound, no-capture permission probe, lifecycle cleanup, signed-batch detection, IOC expiration/allowlisting and role/scope checks without opening the Windows capture driver. Browser tests stub network start/stop routes and never launch a real collector. A PowerShell parser check validates the Windows reader without reading local event logs. Scenarios use TEST-NET documentation IPs; no test opens a socket or performs reconnaissance.

From the repository root, run:

```powershell
Push-Location backend
..\.venv\Scripts\python.exe -m pytest -q
..\.venv\Scripts\python.exe -m ruff check sentinel tests migrations
Pop-Location
Push-Location frontend
npm.cmd ci
npm.cmd run build
npm.cmd run test:e2e
Pop-Location
```

E2E runs through the real local API and React interface in Playwright Chromium. Install its browser on first run with `npx playwright install chromium`. Node/Vite/npm dependency update advisories require review and clean `npm audit` when registry access is available. Compose uses real PostgreSQL and Redis healthchecks; test database migration against production-equivalent PostgreSQL before changing schema policy.

## Quality metrics

The lab compares exact detected rule IDs to a scenario's reviewed expected IDs, calculates scenario-local rule precision/recall and time from first received telemetry to first matching alert, and displays missed/unexpected rule names. The suite enforces 100% rule-set recall and no unexpected rule matches on those synthetic fixtures. These assertions measure **known constructed examples, not live-world detection quality**. They do not prove time-to-proposal, organizational detection precision, data-ingestion reliability across any real connector, AI assessment accuracy, or effectiveness against an unknown intrusion. The automated intrusion sim tests machine-speed sequence evidence without guessing the tool's name. Do not advertise benchmark values as empirical organizational attack-detection performance.

## Negative and extension test requirements

Each connector release should add signedness, role and tenant isolation, timestamp skew, contradictory evidence, null/invalid/non-ASCII input, giant payloads, late-arrival concurrency, dedup conflict, PostgreSQL rollback and queue backlog/throughput cases. Each model/provider change should test prompt injection, malformed/schema-wrong JSON, forged IDs and times, timeout, redirect, huge streamed body, unavailable endpoint, secret redaction, access/egress denial and exact provider data transfer. Each real response integration needs unowned and critical targets, stale incident, bypassed MFA, two-person quorum, fail-open/network uncertainty, retry/idempotency, expiry, kill switch, independent read-back, rollback, least-privilege proof and blast-boundary tests in an isolated sandbox.

## Production evidence gap

There is no third-party penetration test, secure-code audit, dependency review certificate, HA/load/chaos test, data-retention certification, privacy/regulatory assessment, incident recovery exercise or real adapter evaluation. Completion of unit or UI tests is not a deployment authorization.

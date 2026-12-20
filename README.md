# KingsGuard

> **Alpha prototype.** KingsGuard is for authorized lab and pilot use. It is an early working vertical slice, is not production-certified, and does not replace a managed endpoint security product.

KingsGuard is a defensive event-ingestion, deterministic detection and analyst investigation platform. Responses are simulated by default; its Windows desktop pilot also offers one tightly scoped, human-approved Windows Firewall IP block.

## Install the Windows desktop client

Requirements for building the installer: Windows 10/11 x64, PowerShell, Python 3.12+, Node.js 22+, npm and `uv`.

Open PowerShell at the repository root, then run:

```powershell
.\scripts\setup.ps1
Push-Location desktop
npm.cmd run build:win
Pop-Location
.\desktop\dist\KingsGuard-Setup-0.3.19-x64.exe
```

Local `npm.cmd run build:win` builds are explicitly identified as unsigned development artifacts unless signing variables are configured. Version 0.3.11 adds a Windows GitHub Actions workflow that requires a code-signing certificate and password, forces Authenticode signing, checks the expected publisher, and uploads a SHA-256-checksummed installer artifact. Setup requests administrator permission to install the Windows sensor service. On first launch, create the local administrator account in the app. Its SQLite database is stored under the current user's KingsGuard application-data folder; the desktop runtime ignores the development `.env` file. Back up that folder before uninstalling or moving the data.

For an authorized remote Windows endpoint, administrators can issue a one-use 20-minute pairing token using **Pair remote endpoint** on its Sensor connectivity row. The standalone endpoint package installs the fixed Windows Event Log collector as an auto-start Windows service. It exchanges the token over verified HTTPS and stores the returned sensor key using machine DPAPI in an ACL-protected ProgramData directory.

For home-LAN network visibility, KingsGuard now includes a continuous Linux Suricata EVE sensor. It follows selected alert, DNS and TLS metadata from `/var/log/suricata/eve.json`, queues minimized events in an authenticated encrypted outbox during hub outages, and reports signed queue and source health. Sensor connectivity shows bounded counts since the last acknowledged heartbeat, rejected records and detected rotation gaps. The service runs unprivileged and does not configure Suricata or capture packets itself. Provide Suricata an authorized switch mirror or router traffic export in passive IDS mode. See [SURICATA_SENSOR.md](SURICATA_SENSOR.md) for installation and pairing. Service installation and start/stop currently use systemd on the Linux host.

Build a small Linux sensor release archive with `python scripts/build_suricata_sensor_package.py`. It contains only the Suricata sensor modules, systemd installer and hash-pinned runtime dependencies, plus a SHA-256 sidecar. During installation the Linux host downloads verified wheels from its configured Python package index. See [SURICATA_SENSOR.md](SURICATA_SENSOR.md) for package installation and limitations.

Build the remote sensor package from a Windows checkout with `.\scripts\build_remote_sensor.ps1`. It creates `dist\KingsGuard-Windows-Sensor-0.1.0.zip` with administrator install/uninstall scripts and a SHA-256 manifest. The remote package is separate from the desktop installer; distribute it through an approved endpoint-management channel. See [REMOTE_SENSOR_PACKAGE.md](REMOTE_SENSOR_PACKAGE.md), [WINDOWS_SENSOR.md](WINDOWS_SENSOR.md#remote-windows-endpoint-service), and [DEPLOYMENT.md](DEPLOYMENT.md#optional-https-gateway-for-remote-windows-sensors).

KingsGuard starts its local API and detection worker as the signed-in user, opens the console in its own desktop window, and adds itself to Windows sign-in startup. Closing the window minimizes KingsGuard to the tray. Choose **Quit KingsGuard and stop local monitoring** to stop it; the tray menu can disable sign-in startup. The separate Windows sensor service runs as LocalSystem so Windows Packet Monitor can capture traffic, but it idles until an administrator starts an authorized collector in the GUI. The service accepts only fixed Windows Event Log or passive Packet Monitor settings for one authorized asset; it does not run arbitrary commands. Enroll and authorize this PC, then use **Start monitoring** or **Start packet monitoring**. Each page has an optional setting to resume that collector when KingsGuard starts at sign-in. Administrators can rotate a sensor key from Asset inventory; the old key stops working immediately, a matching local collector stops, and KingsGuard shows the new secret once for reconfiguration. The application itself remains unprivileged.

If the desktop API process exits unexpectedly, KingsGuard retries it with short backoff and relaunches the dashboard. It stops automatic retries after three restarts within five minutes and asks the operator to reopen the app, preventing an endless crash loop. The Windows service separately uses Windows Service Control Manager recovery actions.

The installed Network monitor uses Windows' built-in Packet Monitor to analyze metadata for traffic delivered to this PC. It does not capture every conversation on the LAN; broader visibility needs an authorized switch mirror, router/gateway feed, or network sensor. The local development browser workflow remains separate and uses **KingsGuard Network Capture.cmd** for its UAC elevation.

The desktop client can connect to a separately deployed home hub. Open the KingsGuard tray menu, choose **Connect to a home hub…**, and enter the hub's HTTPS origin, such as https://home-hub.example:8443. KingsGuard checks its health endpoint, verifies the TLS certificate normally, and pins the dashboard to that exact origin. **Switch to this PC’s local data** returns to standalone mode. Hub and local data are separate and are not synchronized. Selecting the hub stops the local API and collectors on this PC. Remote sensors already paired to the hub can continue reporting, including an enrolled Linux Suricata sensor. Switching back starts the local profile again. A sensor sees only traffic delivered by an authorized mirror or router export.

The Overview page's **Monitoring coverage** snapshot distinguishes authorized endpoint/server assets with enabled sensors, sensor check-ins and queue health, local Windows event-collector state, and recent Packet Monitor loss or missing counters. It reports the state available to KingsGuard; it does not prove every event source is configured, independently attest a sensor, or treat a quiet event stream as an all-clear. Signed sensor health is an operational report from the sensor and can be false if that sensor is compromised.

## Run the desktop app from source

After `scripts\setup.ps1`, use `scripts\desktop.ps1`. It opens the same KingsGuard desktop window without opening a browser. The development browser profile remains available with `scripts\dev.ps1` at `http://localhost:5173`.

The desktop client supports either a local single-user deployment or a connection to a separately deployed single-organization hub. KingsGuard supports one organization per KingsGuard server. Its name is a display identity, not a tenant security boundary. Multi-organization isolation, centralized sensor deployment, signed enterprise releases and production server qualification remain future work. The separate remote sensor package is an unsigned pilot. Its LocalSystem service passed one hosted Windows lifecycle qualification, but has not had independent security review. The full desktop installer lifecycle check remains unverified after a hosted run was cancelled at its time limit. Live infrastructure response remains limited to explicitly approved pilot actions. Keep the client on trusted Windows systems.

## Endpoint protection on Windows

Microsoft Defender Antivirus is the real-time prevention engine on supported Windows PCs: it scans files and activity as they are accessed. KingsGuard does not replace Defender, install an antivirus driver, or claim to block malware by itself. The **Endpoint protection** page reads Defender posture and the local Defender Operational log. It shows the last 30 days of selected scan, detection, protection-state and engine-error events using fixed summaries and Windows event record IDs; file paths, threat names and raw messages are not returned. A KingsGuard administrator can request a Defender quick scan or security-intelligence update; Windows presents a UAC prompt before PowerShell launches the fixed Defender operation. After a quick-scan request, KingsGuard matches a recorded scan start, completion or cancellation by timestamp and hashed Defender scan reference when available. Multiple scans, missing references or unavailable logs remain explicitly ambiguous; no match does not prove the request failed, and a match does not prove the request caused the scan. KingsGuard cannot independently assess Defender's remediation outcome. Use Windows Security for detection and remediation details. No matching event does not establish that a PC is threat-free. KingsGuard does not change Defender settings or exclusions. To stream Defender events into incident correlation, keep **Microsoft Defender Operational log** selected (it is selected by default) when starting the local Windows event sensor.

## Browser development profile

Setup generates `.env` with unique development-only keys and an administrator password; read `SENTINEL_ADMIN_PASSWORD` there. Keep `.env` private. The development browser account is `admin`; add least-privilege accounts from `backend` with `..\.venv\Scripts\python.exe -m sentinel.cli create-user analyst01 --role analyst`.

The ordinary `scripts\dev.ps1` launch stays at standard user privilege. To use live packet monitoring in this development profile, double-click **KingsGuard Network Capture.cmd** and approve the Windows administrator prompt. This restarts only the local API with administrator permission, keeps the UI and worker at standard privilege, and opens the GUI. If Network monitor has no eligible sensor, an administrator can use **Set up this PC** to authorize and enroll the local endpoint; this setup does not capture traffic. A separate authorization checkbox and click on **Start packet monitoring** are still required. Use this launcher only on a trusted development PC.

Rotate a local development administrator password and update its database hash with `.\.venv\Scripts\python.exe scripts\rotate_local_admin.py`. The helper supports the local SQLite profile only and never prints the new secret.

The local profile uses SQLite, a one-second durable database worker, cookie sessions, a Vite proxy and offline investigations. Stop the owned development processes with `.\scripts\stop.ps1`. Review `.local\api-error.log` and `.local\worker-error.log` if startup fails.

In Packet Monitor mode, `scripts\stop.ps1` may request Windows administrator approval to stop the elevated API process.

## Docker Compose

Requirements: Docker Engine or Docker Desktop with Compose v2. Install dependencies and prepare the environment using the PowerShell steps above. Build and run the PostgreSQL/Redis profile with:

```powershell
docker compose up --build
```

Visit `http://localhost:8080`. The Compose services are PostgreSQL, Redis, FastAPI, the durable worker and a compiled React console behind Nginx. Port 5432, Redis and the API are not published on the host. Configure OIDC and TLS before exposing this development deployment to other networks. Stop it with `docker compose down` (data remains in the named database volume); `docker compose down -v` deletes all database data.

## Verify

From the repository root, run:

```powershell
Push-Location backend
..\.venv\Scripts\python.exe -m alembic upgrade head
..\.venv\Scripts\python.exe -m pytest
..\.venv\Scripts\python.exe -m ruff check sentinel tests migrations
Pop-Location
Push-Location frontend
npm.cmd ci
npm.cmd run build
npm.cmd run test:e2e
Pop-Location
```

The Playwright suite starts the native API and worker against a fresh isolated SQLite database. It needs `.env` and either installed Google Chrome or Playwright Chromium; if neither exists, run `npx playwright install chromium`. `npm audit` reports an upstream high severity `picomatch` advisory in Vite's development toolchain; the npm registry currently has no newer patched `picomatch` release. The Vite development server binds loopback only; the production image contains compiled static files and Nginx, not Vite or its development dependencies. Re-run audit and review a fixed upstream release before enabling wider development-server exposure.

## First use

Sign in. Run **Simulation lab → Password spray** and wait for the worker. The result reports rule precision, recall and time to detection for that named synthetic scenario. Run **Blocked inbound port probing** and **Below-threshold inbound noise** to verify the Windows Firewall receive/drop rule and its negative control; synthetic telemetry does not touch the network. Real inbound firewall detections require Windows Firewall logging to be enabled by an administrator and selected on the sensor. Run **Defender remediation failure** to validate that an EDR event flows into the dedicated detection rule with traceable evidence; this is synthetic telemetry only and does not run Defender or create a threat. Review **Intrusion detection** for correlated detections, evidence, MITRE ATT&CK references and offline investigations. A detection is a lead for review, not proof of compromise. Confirm or reject through explicit analyst feedback; feedback does not silently change or train rules. Try the benign scenario to test a negative control.

In the Compose stack, provision a second operator interactively with `docker compose exec -it api python -m sentinel.cli create-user analyst01 --role analyst`.

## Connect one Windows endpoint

Follow [WINDOWS_SENSOR.md](WINDOWS_SENSOR.md) to authorize an asset and enroll a narrowly scoped sensor. In the installed client, an administrator can start and stop the host event reader from **Asset inventory → Sensor connectivity** and packet metadata capture from **Network monitor**; the fixed Windows sensor service runs these collectors separately from the normal user app. The event reader uses selected Windows event IDs and optionally the existing local firewall connection log; it never enables logging or changes rules. Network monitoring uses the built-in Windows Packet Monitor for visible network-interface sources on this computer, suppresses hidden duplicate source IDs, filters out non-interface stack sources, and fails closed if Windows cannot provide the sources. If its bounded reader queue fills, capture stops and reports unprocessed frames. Its traffic summary groups the latest loaded network events by endpoint pair and protocol. If no eligible sensor exists, **Set up this PC** creates the local authorized endpoint and sensor identity without starting capture. A bounded packet prefix is examined briefly in memory to extract IP, port, DNS and TLS-name metadata, then discarded; packet payloads are not stored or sent. The installed capture sees traffic delivered to this PC, not all traffic on the LAN; an authorized switch mirror or gateway sensor is needed for broader coverage. The source development browser profile uses the separate UAC launcher. Neither collector scans devices or takes response actions.

An administrator can register an authorized asset, enroll a sensor scoped to that asset and retrieve its credential **once** under Asset inventory. Retain the secret in an operating-system secret manager. Submit normalized JSON with `sentinel ingest-file path.ndjson --sensor sensor-id`; set `SENTINEL_SENSOR_SECRET` in the process environment or provide it at the hidden prompt. The file contains one normalized event per line. Network collectors must call the documented authenticated API, use HTTPS and keep the one-time credential private. Revoke a lost sensor promptly.

Response actions default to simulation. In the installed Windows desktop, an administrator may enable **Windows Firewall live IP blocking** in Response Center. It supports one public IP evidenced by an incident and explicitly authorized in inventory. A different responder and administrator must approve; a responder then requests the action and confirms Windows UAC. Windows is asked to create temporary inbound and outbound block rules with an absolute expiry. **Verify Windows state** checks the exact local rule properties and scheduled rollback task; it can also confirm that both rules and the task are absent after rollback. This readback does not prove end-to-end traffic enforcement. No other containment action is live, and alerts never trigger automatic blocks. See [RESPONSE_POLICIES.md](RESPONSE_POLICIES.md).

## Project structure

`backend/sentinel/` contains the API, schema, authentication, data models, queue worker, deterministic rules, correlation, investigation, response policy, simulation and intelligence importer. `backend/migrations/` has the initial Alembic migration; `backend/tests/` tests the security and detection paths. `frontend/src/` is the React/TypeScript operator console. `scripts/` contains local setup and lifecycle scripts. `docs/` and the linked root documents describe scope, controls and later phases. `compose.yaml` and the two Dockerfiles provide the container profile.

## Roadmap and honest scope

The normalized API accepts Windows, Sysmon, Linux audit/auth, firewall, DNS, Entra, CloudTrail, EDR and SIEM source labels after an administrator enrolls and authorizes an asset. The Windows Event Log reader and built-in Windows Packet Monitor sensor are opt-in. The installed local desktop can collect Windows Event Log and packet metadata through its separate Windows service for this PC; its Sensor connectivity panel shows the encrypted local event outbox depth and reports capacity, storage and delivery problems. Separately authorized Windows Event Log agents can send signed telemetry through the optional private HTTPS Compose gateway and retain a DPAPI-protected local outbox across ordinary outages; their signed heartbeats report bounded queue counters to the central sensor inventory without event contents. The Linux Suricata service continuously follows EVE JSON, uses a bounded Fernet-authenticated encrypted outbox and reports signed queue and reader health. The desktop shows counts accumulated since the last acknowledged heartbeat, rejected or unsupported records and rotation-gap warnings. It has unit and synthetic lifecycle coverage, but live Linux package qualification and a real mirrored home-network test remain outstanding. Packet Monitor sees only traffic reported at this machine's interfaces; whole-LAN visibility requires an authorized network mirror or gateway feed. Other source labels need their own approved collector or connector. STIX 2.1 simple IP/domain indicators and a bounded CISA KEV file import are present; TAXII feed polling, remaining native collectors, cross-tenant isolation, production OIDC lifecycle flows, live account or endpoint containment, and automatic response are not.

The project is at foundation / early controlled-response simulation. It lacks independent security review, production load/HA validation, regulated compliance assessment, external audit replication and operational service-level qualification. SQLite is single-host development storage; use PostgreSQL for a multi-service deployment. Redis is health/extension infrastructure and never replaces the durable database event queue. AI investigation is optional, cannot invoke tools, and always has a deterministic fallback. See [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md) and [DEPLOYMENT.md](DEPLOYMENT.md) for specific readiness limits.

## License and usage

No third-party security-scanning or offensive capability is included. The simulation generator emits records; it performs no network reconnaissance, execution or exploitation. Review [THREAT_MODEL.md](THREAT_MODEL.md) before connecting real telemetry.

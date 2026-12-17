# Home network to server rollout plan

Prepared 2026-12-15

## Goal

Start with one authorized home network. Collect endpoint security events and passive network alerts in one KingsGuard workspace. After the home setup demonstrates reliable visibility and evidence-backed detections, extend the same sensor protocol to a secured central server for an organization.

“Everything” means activity exposed by enrolled devices, network sensors and connected services. A sensor cannot report events it cannot observe. Network encryption also limits what a passive sensor can inspect.

## Current starting point

- The Windows desktop monitors this PC’s Windows events and traffic delivered to this PC. The local Windows Firewall log is optional.
- The standalone Windows Event Log sensor can pair with a private HTTPS gateway, but it remains an unsigned pilot without central fleet management.
- Desktop 0.3.16 can connect to a separately deployed HTTPS hub. The local and hub databases remain separate.
- The signed gateway supports one-asset sensors, including a new `network_sensor` asset type and one-use pairing flow for a Suricata host.
- The default Compose UI is bound to loopback. The remote sensor gateway can bind to a selected private address with HTTPS, but it is still a development deployment.

The desktop connection mode and continuous Linux Suricata follower are implemented. The home pilot still needs a deployed hub, installed service, and authorized mirrored traffic before it can provide LAN-wide visibility.

## Target home layout

```mermaid
flowchart LR
  Devices[Authorized PCs, phones, servers and IoT devices]
  Mirror[Router export or switch mirror feed]
  Sensor[Passive Linux network sensor running Suricata]
  Windows[Windows endpoint event sensors]
  Hub[Home KingsGuard hub with API, worker and database]
  Client[Windows desktop client]

  Devices -->|Traffic visible at gateway or mirror| Mirror
  Mirror --> Sensor
  Sensor -->|Signed, minimized security events| Hub
  Windows -->|Signed host events| Hub
  Client -->|TLS authenticated session| Hub
```

The network sensor must receive a copy of the traffic for each network segment in scope. A managed switch mirror port or a router/gateway export can provide that view. A consumer router that offers neither cannot provide complete LAN traffic visibility to an external sensor. In that case the pilot must document the uncovered segments and choose a supported gateway or switch design before claiming network-wide coverage.

The default home design is an always-on hub plus a passive Linux sensor connected to a managed switch mirror port or a supported router export. If the router or switch cannot provide a traffic copy, the plan must select a supported gateway or document the missing network visibility before deployment.

## Stage 0 — map the home network

### Work

- Record the devices and network segments the owner wants KingsGuard to monitor.
- Identify the router and switch capabilities, including traffic mirroring, flow export, VLANs, guest Wi-Fi and DNS logging.
- Choose an always-on home hub location and a Linux sensor location. They may share one small machine for the first pilot if it has a suitable network interface.
- Choose a passive traffic source. Keep the sensor outside the forwarding path for the first rollout.
- Define event retention, who can sign in, and which household devices are excluded.

### Exit checks

- The intended home assets and network segments are listed in an authorized scope.
- The network can deliver a copy of traffic to the sensor, or the documented home pilot is explicitly limited to host events and available router logs.
- The hub can be reached by enrolled sensors over an authenticated encrypted connection.

## Stage 1 — create a home hub and desktop connection

### Work

- Add a supported single-organization hub mode using PostgreSQL, the durable worker and the existing private HTTPS gateway pattern.
- Bind remote access only to an operator-selected private interface. Require TLS, authenticated sensor enrollment, per-sensor asset scope, replay protection, rate limits and encrypted local queues.
- Implemented in desktop 0.3.16: the native KingsGuard client can open a selected home hub over TLS while retaining its current local mode for standalone use. The profile verifies the health endpoint and pins dashboard navigation to the configured origin.
- Show which endpoint, network and log sources are reporting. Distinguish a quiet source from an unavailable or unconfigured source.
- Implemented: signed sensor check-ins and bounded queue health are shown in the desktop inventory. Suricata source counts accumulated since the last acknowledged heartbeat, rejected/unsupported records, rotation-gap status and fixed reader errors are visible centrally, and stale source reports are marked in monitoring coverage.
- Remaining: add source-interface/segment inventory and independent collector-loss metrics where the operating system exposes them. Sensor-reported heartbeat data cannot attest that a compromised host is truthful.

### Exit checks

- A sensor can send events to the home hub without opening database or Redis ports to the LAN.
- The desktop client can connect to the selected hub and display its incidents and assets.
- Unpaired sensors, out-of-scope assets, expired credentials and replayed messages are rejected and audited.
- Hub restart and network outage preserve queued events and report any loss clearly.

## Stage 2 — add passive network detection

### Work

- Implemented: a Linux service follows Suricata EVE JSON-lines output in passive IDS deployments. It drains available renamed logs during rotation, holds incomplete records, advances a cursor only after durable queueing, and reports signed outbox health.
- Implemented: the adapter maps reviewed alert, DNS-query and TLS server-name records into KingsGuard’s normalized schema. It excludes packet payloads and flow-volume metrics.
- Implemented: network-sensor assets can use the existing one-use HTTPS enrollment flow and remain scoped to exactly one authorized asset.
- Remaining: qualify the installer and systemd restrictions on supported Linux distributions, validate source-log permissions and rotation with real Suricata, and exercise the full path with an authorized mirror/router export.
- Implemented through the existing signed sensor identity and normalized event schema. Evidence retains event time, sensor scope, signature ID, priority, source/destination and protocol where available.
- Exclude packet payloads, captured files, credentials and PCAP retention from the default integration.
- Implemented: the service uses the existing 64 MiB encrypted outbox and signed queue/source-health heartbeat. The dashboard and local status command report bounded per-report EVE counters, malformed-record counts and rotation gaps without event content.
- Correlate Suricata alerts with existing Windows endpoint, authentication, DNS and firewall evidence. Display the original Suricata signature as sensor evidence, not as a conclusion that compromise occurred.

Suricata’s EVE output provides JSON alerts and protocol metadata. See the [official EVE output reference](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html). Keep the first deployment passive. Inline traffic prevention requires a separate design, policy and rollback qualification.

### Exit checks

- Synthetic EVE fixtures create expected KingsGuard events and evidence-linked alerts with source references and timestamps intact.
- Negative controls do not alert on benign DNS, TLS and routine flow metadata.
- Automated tests cover restart-safe cursors, malformed and oversized records, rotation, queue saturation, hub outage/retry and pairing scope. These paths retain the cursor until events are durably queued.
- No integration path stores packet captures or forwards unapproved payload fields.
- The dashboard shows sensor check-ins, encrypted queue health, and Suricata heartbeat-window reader counts and errors. Source interface/segment inventory and independent evidence of any traffic that never reached the sensor remain open.

## Stage 3 — connect home endpoints and services

### Work

- Pair each authorized Windows endpoint to the home hub. Enable only approved Windows Security, System, Defender, Sysmon and Firewall sources.
- Add an approved Linux event source after the network sensor path is stable. Keep macOS and mobile telemetry as later connectors.
- Connect home router, DNS resolver and firewall logs when they can be exported securely.
- Keep scanner, backup, game, smart-home and maintenance devices identifiable so analysts can investigate expected automation and noisy devices.
- Add an inventory view showing coverage by device and source. Show excluded devices and stale sensors.

### Exit checks

- A home operator can see which authorized assets are enrolled and which event categories are actually reporting.
- Every detection links to the stored event evidence used to create it.
- A stopped or disconnected sensor produces a health warning, not a “safe” status.
- Safe synthetic scenarios cover port probing, failed logins, successful access after failures, privilege changes, lateral movement and unusual transfer metadata.

## Stage 4 — home pilot and tuning

### Work

- Run the hub and sensors in passive monitoring mode.
- Review false positives, event volume, resource use, queue depth and sensor loss.
- Tune bounded thresholds and approved-automation entries through the existing controlled rule interface.
- Test backup and restore of the hub database and event history.
- Do not enable automatic containment during this stage.

### Exit checks

- The pilot has documented coverage gaps and known false-positive sources.
- Sensor health alerts are reliable through routine restarts and network outages.
- An analyst can reproduce every alert from its cited events.
- Backup restoration and emergency stop have been exercised in a lab.

## Stage 5 — extend to a central server

### Work

- Deploy the same hub services on an organization-managed Linux server or private cloud environment.
- Keep one organization per isolated deployment until KingsGuard has independently tested tenant isolation.
- Add production OIDC, certificate management, secret rotation, hardened TLS, firewall rules, database backup and restore, retention controls, external audit checkpoints and operational monitoring.
- Provide signed endpoint and network sensor packages with versioned configuration and managed rollout.
- Add site identity and asset scope so a sensor cannot submit events for an unrelated company or location.
- Add capacity, load, outage recovery and upgrade tests before enrolling a larger fleet.

### Exit checks

- The server passes installation, upgrade, rollback, backup/restore and sensor recovery tests on a clean environment.
- Sensors authenticate using scoped credentials that can be revoked and rotated.
- Event loss, worker backlog, storage exhaustion and server outages generate operator-visible alerts.
- Independent security review and deployment-specific approval are complete before real company telemetry is connected.

## Stage 6 — identity, cloud and response

After the central ingestion path is reliable, add connectors for Microsoft Entra sign-ins and audit changes, AWS CloudTrail, VPN, email and SaaS audit logs. Keep each connector source-specific and validate its event fields before enabling detections.

Containment remains a separate phase. Begin with simulation, then integrate only narrowly scoped approved actions with human approval, expiry, rollback and emergency stop. Network detection does not automatically authorize blocking.

## Explicit limitations

- A network sensor sees only traffic delivered to its interface or exported by a router or switch.
- Encrypted connections usually expose metadata while application contents remain encrypted.
- Devices outside the authorized inventory, offline devices and services without connected audit feeds remain outside observed coverage.
- The home hub is a pilot. It does not establish production readiness, multi-tenant isolation or company-scale capacity.
- Suricata detections and endpoint records are evidence for review. They do not prove intent, actor identity or successful compromise by themselves.

## Next implementation order

1. Deploy the existing private HTTPS hub and verify Windows event-sensor enrollment from an authorized endpoint.
2. Configure Suricata in passive mode on a host receiving an authorized mirror or router export.
3. Install and pair the continuous Linux agent, then verify signed check-ins and minimized EVE events at the home hub.
4. Validate the full path with synthetic EVE fixtures and the existing detection lab.
5. Pair the Windows endpoint sensors and show source-level coverage.
6. Run and document a home pilot before preparing the central-server deployment profile.

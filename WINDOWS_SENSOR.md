# Windows sensor

KingsGuard has opt-in Windows sensors for one explicitly authorized asset. The local host event reader and **Network monitor** are started by an operator in the desktop app; the separate remote Windows Event Log agent can run as a Windows service after an administrator installs and pairs it. The Network monitor uses Windows' built-in Packet Monitor API to passively analyze selected packet metadata. These sensors do not discover devices, probe networks, execute event content or perform containment.

## Remote Windows endpoint service

Build the standalone Windows agent package from a Windows development checkout with PowerShell: scripts\build_remote_sensor.ps1. This produces dist\KingsGuard-Windows-Sensor-0.1.0.zip with the collector/service runtime, install and uninstall scripts, and a SHA256SUMS.txt manifest. Verify the checksum from the trusted release channel before distributing it. Development packages are unsigned.
Pairing requires a one-asset sensor scoped to exactly one authorized endpoint/server. The random bearer token is stored server-side only as a SHA-256 digest, expires after 20 minutes and can be redeemed once. It provides no KingsGuard user login or response permission.

Enroll one endpoint/server asset and a sensor scoped only to that asset in **Asset inventory → Sensor connectivity**, then choose **Pair remote endpoint**. Transfer the shown one-use token, sensor ID and asset ID through an approved secure deployment channel. On the endpoint, extract the standalone package, open PowerShell as an administrator, and run Install-KingsGuardSensor.ps1. The hidden token prompt and service setup are documented in [REMOTE_SENSOR_PACKAGE.md](REMOTE_SENSOR_PACKAGE.md). The installer starts the fixed Windows event collector service after successful pairing.

### Source development profile

The following manual flow is for a source checkout and runs the event collector in the foreground rather than installing a service:

```powershell
$secureToken = Read-Host 'One-time KingsGuard pairing token' -AsSecureString
$tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureToken)
try {
    $env:SENTINEL_SENSOR_ENROLLMENT_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
    Remove-Item Env:\SENTINEL_SENSOR_SECRET -ErrorAction SilentlyContinue
    .\.venv\Scripts\python.exe -m sentinel.windows_sensor `
        --api-url https://kingsguard.example.test:8443 `
        --sensor-id collector-01 `
        --asset-id workstation-01 `
        --channel Security `
        --channel System
} finally {
    Remove-Item Env:\SENTINEL_SENSOR_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer)
    $secureToken.Dispose()
}
```

Run this source profile only on an authorized Windows endpoint from a checkout with the sentinel package installed. For a private CA, add `--ca-bundle C:/path/to/organization-root-ca.pem`; TLS hostname and certificate verification remain enabled. The source CLI stores its key with current-user DPAPI beside its cursor. The standalone service package instead uses machine DPAPI and an ACL-protected ProgramData configuration so LocalSystem can read the approved key.

## Event coverage

Select one or more channels explicitly:

- `Security`: logon success/failure (4624/4625), special privileges (4672), process starts (4688), service/task creation (4697/4698), account creation (4720) and group membership changes (4728/4732/4756).
- `System`: service installation (7045).
- `Microsoft-Windows-Sysmon/Operational`: process start (1), network connection (3), registry changes (12/13/14) and DNS query (22). Sysmon must already be installed and configured by the system owner.
- `Microsoft-Windows-Windows Defender/Operational`: selected Defender detections, remediations, attack-surface-reduction/network-protection events, protection-disabled state (5001) and engine errors (5008). KingsGuard keeps only the event ID, timestamp, authorized asset ID and a fixed outcome label; it does not forward event message text, file paths or command content from this channel.
- Optional Windows Defender Firewall log: `pfirewall.log` ALLOW/DROP connection records, source/destination IPs and ports, and direction. Enable firewall logging separately through the Windows Firewall profile policy before selecting this source; KingsGuard never changes firewall settings. The default path is `%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log`.

When the firewall log includes direction, the **Blocked inbound service probing** rule raises an investigation alert for eight distinct ports recorded as `DROP RECEIVE` from one source to one enrolled host within 60 seconds. It requires the existing log source, does not indicate that access succeeded, and does not change firewall policy.

Other event IDs and channels are ignored. The firewall reader accepts only the standard log path and supported header format. On its first run it stores the current end-of-file as a baseline and forwards only later complete records; it does not upload old firewall history. KingsGuard receives the enrolled asset ID as the event host, never a host name chosen by an event. The Event Log reader sends only named event fields; it does not send rendered messages or raw XML. The firewall reader does not send packet contents, process names, or per-packet size values. Process command lines are excluded by default. They can contain personal data or tokens, so include them only with an approved collection policy and the `--include-command-line` flag.

## Installed Windows desktop client

Version 0.3.10 adds conservative quick-scan lifecycle tracking to the 0.3.9 read-only Defender activity view on **Endpoint protection**. The activity query checks the last 30 days of a fixed Windows Defender Operational event allowlist. Scan event references are one-way hashes; only normalized scan type, event/record IDs, timestamps and fixed summaries are shown. After the fixed quick-scan request is accepted, KingsGuard looks for a start within two minutes and a matching completion or cancellation by Defender scan reference for up to 30 minutes. Multiple starts, a missing reference, or unavailable activity are shown without attribution. A missing event does not prove the request failed, and a timestamp/reference match cannot prove the request caused the scan; Windows Security remains the place to review scan and remediation details. The view omits raw scan IDs, threat names, paths and raw event text. Version 0.3.8 adds read-only verification of a requested Windows Firewall block and its scheduled removal task. The installed desktop supports an optional, human-approved block for one public IP, with a fixed absolute expiry. Enable it from **Response center**; each request needs two independent approvals and another Windows UAC confirmation. **Verify Windows state** checks the rule properties and scheduled task, and can confirm their removal after rollback. A matching local rule readback does not guarantee end-to-end traffic blocking. Version 0.3.7 added the optional block request. Version 0.3.6 added a synthetic Defender remediation-failure lab case. Microsoft Defender remains the antivirus engine; KingsGuard is not a replacement antivirus engine.

The Defender Operational checkbox is selected by default when an administrator configures a local event collector. The administrator still confirms the authorized asset and clicks **Start monitoring**; existing saved collector settings are not changed automatically.

The 0.3.5 per-machine installer registers a Windows sensor service and requires administrator approval. The service runs as LocalSystem and starts with Windows, but it remains idle until the GUI writes an explicitly selected sensor config. KingsGuard's Electron app and local API continue running as the signed-in user without elevation. Start and stop Windows Event Log collection from **Asset inventory → Sensor connectivity** or packet metadata capture from **Network monitor**. Each button requires an enabled sensor for one authorized endpoint/server plus a separate local-collection confirmation. The ProgramData config is ACL-protected and its HMAC secret is protected with Windows DPAPI for machine use; the service accepts only the fixed Event Log and Packet Monitor programs, allowlisted sources and the local loopback API. It stops a collector when the app quits or the API becomes unavailable. In-place installer updates preserve this explicitly authorized config; a full uninstall removes it.

If the local API process exits unexpectedly, the desktop restarts it with 1, 3 and 10 second backoff and reloads the dashboard. It stops trying after three restarts in five minutes to prevent an endless restart loop; reopen KingsGuard from the Start menu if that limit is reached. The Windows sensor service has independent Service Control Manager recovery actions.

Both collector pages have an optional sign-in restart checkbox. The desktop app starts at sign-in by default; if the restart option is selected, its local API restores that collector config after startup. The service does not monitor before an operator selects a source in KingsGuard. Network capture observes this computer's visible network-interface traffic, not every device on the LAN. Keep this unsigned, LocalSystem-based pilot on a trusted single-user computer. The standalone remote sensor's hosted install, heartbeat, restart, same-version update and uninstall lifecycle passed once. The separate desktop installer lifecycle test was cancelled at its 90-minute limit and is being rerun with bounded process waits. Reboot, true prior-version upgrade and independent security review remain outstanding.

## Source development profile enrollment and run

1. In KingsGuard, add the Windows device as an authorized asset. Give its asset ID the same value used for this collector.
2. Enroll a sensor scoped only to that asset. Copy its one-time signing secret into a password manager; do not put it in a command argument, script, event field or source file.
3. For click-to-run in the source Windows development profile, start KingsGuard with scripts\dev.ps1 or the desktop client, sign in as an administrator, and go to Asset inventory → Sensor connectivity → Configure & start. Choose the approved Windows log sources and confirm that the selected asset represents this computer. Start monitoring launches the collector; Stop collector asks it to finish its current bounded read and stop. The installed client instead runs this fixed collector through its separate Windows service.
4. In the source development profile, run the collector under an account that can read only selected channels. In the installed desktop, the fixed service runs as LocalSystem to support Packet Monitor and can read Windows event channels; choose only the sources approved for this endpoint. The service and config are privileged components, so install only a trusted package.
5. As a CLI alternative, from the KingsGuard project root, enter the sensor secret without echoing it and start only the channels approved for that device:

```powershell
$secureSecret = Read-Host 'One-time sensor secret' -AsSecureString
$secretPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureSecret)
try {
    $env:SENTINEL_SENSOR_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPointer)
    .\.venv\Scripts\python.exe -m sentinel.windows_sensor `
        --api-url http://127.0.0.1:8000 `
        --sensor-id windows-device-01 `
        --asset-id windows-device-01 `
        --channel Security `
        --channel System
} finally {
    Remove-Item Env:\SENTINEL_SENSOR_SECRET -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPointer)
}
```

Replace both example IDs with the values you enrolled. Add `--channel Microsoft-Windows-Sysmon/Operational` only when Sysmon is installed. To also read firewall connection metadata, add `--include-firewall-log` only after an administrator has configured Windows Firewall logging and the sensor account can read the existing file. KingsGuard will not enable logging; its firewall cursor starts at the current end of that file, so only new lines are forwarded. For a single bounded poll, add `--once`. Use `--poll-seconds` to choose a 5–300 second interval and `--since-minutes` to set the Event Log first-run lookback (1–60 minutes; default 5). Press **Ctrl+C** to stop a continuous run.

The CLI default cursor file is under `%LOCALAPPDATA%\KingsGuard`. It contains per-channel Windows record IDs, the firewall log file identity and byte offset, and the selected sensor/asset IDs. The installed service uses an ACL-protected cursor under `%ProgramData%\KingsGuard\state` so its LocalSystem collector can resume after restart. The event agent advances a source cursor only after the corresponding normalized batch is durably stored in its DPAPI-encrypted local outbox; it removes that batch only after the API accepts or recognizes every stable event ID. The readers limit each poll to 500 matching records per source and report when a page limit or file reset is reached. Every minute, the signed sensor heartbeat reports only the bounded outbox event count, encrypted bytes, configured capacity, batch count and a fixed error category. The central sensor inventory shows when those counters were last reported. Heartbeats never contain event contents, file paths, commands or credentials; old agents may still send an empty heartbeat and appear as “Not reported.” These sensor-reported counters are operational health hints, not independently verified evidence. The service writes no raw telemetry log and exposes only sanitized collector status to the local dashboard. It uses fixed arguments, passes the signing key through a restricted child environment rather than its command line, and requests child shutdown by closing its control pipe.

## Passive packet metadata capture

Windows 10/11 includes [Packet Monitor (Pktmon)](https://learn.microsoft.com/en-us/windows-server/networking/technologies/pktmon/pktmon) and KingsGuard calls its Microsoft-signed `PktMonApi.dll` directly. No Wireshark, TShark, Npcap or third-party capture-driver install is needed. Windows requires administrator permission to capture packets; see Microsoft's [`pktmon start` documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-start).

1. Double-click **KingsGuard Network Capture.cmd** in the project folder. If KingsGuard is not running, the launcher starts its local API, event worker and UI. If it is already open, confirm the API restart prompt, then approve the Windows UAC prompt. Restarting the API stops any active local capture and reloads the backend; the browser UI and event worker stay at standard privilege. The API remains bound to `127.0.0.1`. The launcher does not start packet capture.
2. Sign in as an administrator and open **Network monitor**. If it has no eligible sensor, use **Set up this PC** and explicitly authorize the local Windows PC. KingsGuard creates a standard endpoint and local Packet Monitor sensor identity; setup itself does not capture traffic. For other hosts, add and authorize the endpoint/server in Asset inventory and enroll a sensor scoped only to it. Do not reuse a multi-host or production sensor key.
3. Select the local sensor, confirm you are authorized to capture traffic visible on this computer, and click **Start packet monitoring**. Click **Stop capture** to end it. KingsGuard probes driver permission before capture but does not activate a packet session until the start button is pressed.
4. The Packet Monitor session selects visible network-interface sources only, using Microsoft's de-duplicated source list. This avoids repeated copies reported at intermediate Windows stack layers. It sees traffic reported at this PC's network interfaces, which usually means traffic sent or received by this computer. It does not see every conversation between other LAN devices. An authorized managed-switch mirror port or router/gateway sensor is needed for that wider view; KingsGuard does not configure one. If Windows cannot enumerate a network-interface source, the capture fails closed instead of capturing every stack layer.

### Installed desktop client

1. Install KingsGuard using an administrator account. Setup registers the separate sensor service; installation alone does not capture traffic.
2. Open KingsGuard, sign in as an administrator, and authorize this PC from **Network monitor → Set up this PC** if no local sensor is enrolled. This creates only the local authorized asset and sensor identity.
3. Select that sensor, confirm capture authority, and click **Start packet monitoring**. The GUI writes a strict service config; the LocalSystem service starts the built-in packet collector. Use **Stop capture** to clear that config and stop collection.
4. To resume after Windows sign-in, select **Restart this capture when KingsGuard starts at Windows sign-in** before starting. The app/API must start before the service begins collecting. Packet counters and sanitized diagnostics appear in the capture card.
5. The service uses LocalSystem, so treat its installer and ProgramData config as privileged. The GUI/API stay unprivileged, while the service accepts only the bundled collector and local API. Same-user malware can write the config as the installing account; this pilot does not isolate a compromised signed-in account.

### Source development profile
The realtime Packet Monitor stream truncates each packet to at most 512 bytes. A bounded queue holds those bytes briefly in memory while the parser extracts IP addresses, transport ports, TCP SYNs, UDP flows, DNS query names, TLS ClientHello server names, ARP replies and ICMP echo requests. When capture stops, KingsGuard disables the stream and drains the bounded reader queue before reporting final counters, so ordinary shutdown does not discard frames that were already received. Repeated observations of the same normalized flow are coalesced for one second; each emitted record retains the first event ID and timestamp plus an observation count, total observed bytes and last-seen time. Different source/destination ports and domains remain separate, so scan evidence is preserved. The dashboard reports how many repeats were combined. Each capture card includes a **Copy diagnostics** control for its operational status, counters, interface label and collector diagnostic; the copied snapshot excludes packet payloads and network-event contents. Older run records that predate a metric display **not reported** so missing data is not mistaken for zero. It also shows current reader-queue depth, the maximum observed queue depth against its fixed capacity, and the maximum duration from a low-overhead sample of every 256 capture callbacks. Callback timing is a diagnostic sample, not a percentile or latency guarantee. The queue high-water mark is measured during enqueue under the queue's existing lock. KingsGuard then forwards only normalized metadata through the enrolled sensor's signed event API. It uses Packet Monitor's documented maximum ring-buffer multiplier to absorb short scheduling stalls, and displays Windows-reported missed packets separately from collector drops. It also breaks aggregate drops into frame drops, event-queue drops and events still unsent at stop; reports queued events, batch attempts and failures; and shows only a sanitized send-error category, never response bodies or request URLs. Sustained overload can still leave gaps; if the bounded reader queue overflows, KingsGuard stops capture and reports the loss instead of continuing silently. KingsGuard does not write packet bytes to disk, make PCAP files, decrypt TLS, or send packet contents to its API or AI provider. DNS names, TLS server names and IP addresses can still be sensitive metadata; apply the organization's collection, access and retention policy.

Current network detections include port/host reconnaissance, administrative-port connections, unusual DNS, exact active threat-intelligence matches as context only, and changed ARP IP-to-MAC mappings. This first parser does not reassemble streams, inspect full application contents, cover every protocol, identify ARTEX, or prove hostile intent. Review the cited events and benign explanations. It does not run active scans, connect to discovered hosts, block traffic or send counterattacks. Broader protocol signatures and network-wide analysis need a separately scoped Suricata/Zeek or gateway-feed integration and representative validation.

## Transport and data handling

The agent uses the existing sensor HMAC signature, timestamp, nonce and enrolled sensor ID. It sends a small signed heartbeat every 60 seconds so Sensor connectivity shows an active reader even when no matching events occur. The dashboard reports **Online** after a signed heartbeat or accepted event within the last 180 seconds, **No recent check-in** after that window, and **Awaiting first check-in** before the first contact. Revoked sensors remain visibly revoked. The API verifies the signature and rejects heartbeat replay. Redirects and environment proxies are disabled. Non-loopback API URLs require HTTPS; loopback HTTP is supported for local development. Rotate/revoke a sensor if its secret is lost.

## Windows sensor outage buffering

Windows Event Log and optional firewall-log agents use a local encrypted outbox beside the cursor file by default. The command-line agent stores it under the same `%LOCALAPPDATA%\KingsGuard` area; the installed service places it beneath `%ProgramData%\KingsGuard\state`, whose ACL is restricted to SYSTEM, Administrators and the installing user. Windows DPAPI protects each event batch for the Windows identity running the collector. Keep the endpoint profile or ProgramData volume protected with normal Windows disk and backup controls. Outbox filenames reveal only the earliest event timestamp, batch count and a content digest; event fields stay encrypted at rest. The outbox contains normalized telemetry only, including command lines only when that opt-in is enabled.

The outbox is capped at 64 MiB and batches contain at most 100 events. While the API is unavailable, the sensor persists encrypted batches locally and retries them oldest-first. A source cursor advances only after every normalized batch from that read has been committed to the outbox. Stable event IDs make replay idempotent; a batch is deleted only after KingsGuard acknowledges every event as newly accepted or already present. The command-line agent reports queued events, bytes, batches and sanitized delivery errors in its console output. The installed dashboard shows local collector counters; the remote service reports bounded queue counters in its signed heartbeat. If the outbox fills, encryption or disk persistence fails, or an existing batch is corrupt, the collector stops that cycle without advancing the affected source cursor; queued evidence is retained for recovery. Do not delete or edit spool files to clear an error. Investigate disk space, permissions and the diagnostic first.

This protects against ordinary network/server outages, not unlimited downtime: if Windows rotates or truncates a source log before it returns, missing records cannot be recovered from the outbox. Provision enough local disk and source-log retention for the expected outage window. The local desktop reports its service queue depth; the remote service agent stores cursor and spool data beneath `%ProgramData%\KingsGuardRemoteSensor\state` and reports bounded queue counters and safe error categories in signed heartbeats. The central sensor inventory shows the latest values and marks reports older than three minutes stale. This is sensor-reported health and can be falsified by a compromised endpoint.

## Remote authorized Windows endpoints

The local development API binds to loopback and cannot accept another computer's sensor traffic. For a private pilot, configure the optional [HTTPS Compose gateway](DEPLOYMENT.md#optional-https-gateway-for-remote-windows-sensors) on a private host interface with a CA-trusted certificate, then restrict its firewall to approved sensor machines. The remote sensor uses the enrolled asset and sensor IDs and sends signed batches to that HTTPS origin. The API verifies the sensor's one-time HMAC secret and asset scope; it does not grant the sensor a login session or response authority.

The sensor source and its pinned backend dependencies must be installed on the authorized Windows endpoint. Run the collector as an account with read access only to the selected event channels. For a private certificate authority not present in Python's default trust store, copy the organization root/intermediate CA bundle to the endpoint and add `--ca-bundle C:/path/to/organization-root-ca.pem`. This adds CA certificates while retaining hostname and chain verification. Never use a flag or environment setting that disables TLS verification.

For example, from the endpoint's KingsGuard project checkout, enter the one-time secret privately and start only the approved channel:

```powershell
$secureSecret = Read-Host 'One-time sensor secret' -AsSecureString
$secretPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureSecret)
try {
    $env:SENTINEL_SENSOR_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($secretPointer)
    .\.venv\Scripts\python.exe -m sentinel.windows_sensor `
        --api-url https://kingsguard.example.test:8443 `
        --sensor-id authorized-windows-sensor `
        --asset-id authorized-windows-asset `
        --channel Security `
        --ca-bundle C:/path/to/organization-root-ca.pem
} finally {
    Remove-Item Env:\SENTINEL_SENSOR_SECRET -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($secretPointer)
}
```

Replace the example origin, IDs and CA path with the values approved for the deployment. Omit `--ca-bundle` when the gateway certificate chains to a root already trusted by Python. The one-time HMAC secret is passed to the collector through its process environment, not the command line; the local state file stores event cursors only. The endpoint must remain running for continuous collection. Windows Packet Monitor capture remains a separate, locally authorized capability and is not started by this remote Event Log agent.

Security and firewall logs contain account names, IP addresses and operational details. Firewall connection logging can grow quickly and reveal browsing/service destinations. Keep the sensor key and API private, set an organization-approved retention period, restrict who can view event data, and review the command-line exception before enabling it. The optional AI investigation projection remains separately controlled by the existing provider-data policy. The remote service begins collection only after an administrator installs and pairs it; Windows Services can stop it.

Administrators can rotate an enrolled sensor's key from **Asset inventory → Sensor connectivity**. This immediately invalidates the old HMAC key, resets centrally reported check-in/outbox health, and shows the replacement key once. For the packaged remote service, issue a fresh one-time pairing token and run `Install-KingsGuardSensor.ps1 -Reconfigure` on the endpoint. The old key stops working immediately; the encrypted local event outbox is retained while the new configuration is installed. If the sensor is collecting on this desktop, KingsGuard stops that collector and clears its automatic-start preference; use **Configure & start** to resume with the new key. Rotation is rate-limited and audited with a fixed reason code; the secret itself is never written to the audit log. A revoked sensor cannot be rotated.

The host event reader covers only this Windows host and its local firewall log. The Network monitor separately observes only traffic delivered to this PC's network stack. Neither automatically observes every device on a LAN or replaces router/network sensors. Linux, Entra ID, CloudTrail and EDR sources still need their own approved collectors or service connectors. See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) before connecting sensitive telemetry.

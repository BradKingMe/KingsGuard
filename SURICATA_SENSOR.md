# Linux Suricata network sensor

KingsGuard can run a continuous Linux service that follows Suricata EVE JSON-lines output and forwards a reviewed subset to an enrolled KingsGuard hub. The service does not capture packets itself, configure Suricata, change firewall rules, scan the network, or perform containment.

## Network visibility

Suricata must run in passive IDS mode and receive the traffic you are authorized to monitor. For a home LAN, connect its monitoring interface to an approved switch mirror port or configure an authorized router to export a traffic copy. Traffic that never reaches the sensor is invisible to both Suricata and KingsGuard. Keep inline IPS/drop behavior off for this first pilot.

Install and configure Suricata using the operating system's trusted package source. Enable EVE JSON output at `/var/log/suricata/eve.json`, and ensure the file is readable by the `suricata` group. KingsGuard does not install or change Suricata policy. Review the ruleset and capture interface before enabling the sensor.

## Pair and start the service

1. In KingsGuard Asset inventory, register an asset with type **network_sensor**, authorize it, and enroll one sensor scoped only to that asset.
2. Use **Pair network sensor** to issue its one-use token. Keep the token private. It expires in 20 minutes.
3. On the authorized Linux host, install Python 3.12 with virtual-environment support, Suricata, and the `suricata` group. On Ubuntu, the venv support package is `python3.12-venv`. Download the versioned KingsGuard Suricata sensor archive from a trusted release channel and verify its adjacent SHA-256 file.
4. Extract the archive and install the fixed service and sensor package. During installation, pip downloads the package's hash-pinned Linux wheels from the configured Python package index.

   ```bash
   sha256sum -c KingsGuard-Suricata-Sensor-*.tar.gz.sha256
   tar -xzf KingsGuard-Suricata-Sensor-*.tar.gz
   cd KingsGuard-Suricata-Sensor-*
   sudo bash scripts/install_suricata_sensor.sh
   ```

5. Pair it to the private KingsGuard HTTPS origin. The pairing token is entered through a hidden prompt, never a command argument.

   ```bash
   sudo /opt/kingsguard-suricata/venv/bin/kingsguard-suricata-sensor pair \
     --api-url https://home-hub.example:8443 \
     --sensor-id home-suricata-01 \
     --asset-id home-network-sensor
   ```

   Add `--ca-bundle /absolute/path/to/home-ca.pem` when the hub certificate uses a private CA. Publicly trusted TLS needs no custom bundle.

6. Start it at boot.

   ```bash
   sudo systemctl enable --now kingsguard-suricata-sensor
   sudo systemctl status kingsguard-suricata-sensor
   ```

The release package contains only the Linux sensor's required Python modules, its exact hash-pinned runtime dependencies, the systemd unit, and the installer. It excludes the dashboard, backend database services, Windows capture code, credentials, and packet payloads. The package installer creates a dedicated unprivileged `kingsguard` service identity. It receives read access to Suricata logs through the `suricata` group, and has no packet-capture capabilities. The key and one-asset config are stored under `/etc/kingsguard`. Local cursor state, heartbeat-window counters and the encrypted bounded event outbox are stored under `/var/lib/kingsguard-suricata`. systemd restarts an unexpected service exit and restricts writable paths to the state directory.

## Verify and operate

The dashboard's Asset inventory → Sensor connectivity shows signed check-ins, encrypted outbox health, and the latest source-report health. Suricata aggregates bounded record, emitted-event, unsupported-record and rejected-record counts since the last acknowledged heartbeat, plus rotation-gap status and a fixed error category. No EVE content, local file path or secret is included in the heartbeat. If a heartbeat cannot be delivered, counts and warnings remain in the next report. The local diagnostic command shows more detailed follower counters without event content or secrets.

```bash
sudo /opt/kingsguard-suricata/venv/bin/kingsguard-suricata-sensor status
sudo journalctl -u kingsguard-suricata-sensor --since '30 minutes ago'
sudo systemctl stop kingsguard-suricata-sensor
sudo systemctl start kingsguard-suricata-sensor
```

The first start records the current complete end-of-file as a baseline. It follows new complete EVE records afterward. This avoids unexpectedly importing a large historical log. It does not backfill events written before that baseline. If the hub is unavailable, normalized events are stored in an authenticated encrypted outbox capped at 64 MiB. The cursor advances only after the outbox durably accepts the events. A full or corrupt outbox pauses cursor advancement. The service retries delivery and reports bounded queue and source-window counters in its signed heartbeat. The source counters aggregate from the previous acknowledged heartbeat and cap at one million per counter. These are sensor-reported health hints. They do not independently prove that Suricata observed all network traffic or that no telemetry was suppressed.

The follower drains a renamed EVE file before switching to the active file when the rotated file remains available. If external log rotation removes or compresses an unread file, the local status reports a rotation gap. Preserve EVE logs long enough to cover the maximum expected hub outage. The sensor does not claim lossless recovery if source logs are removed before ingestion.

## Data boundary

Only Suricata alert signatures, DNS query names, TLS server names and a limited set of connection metadata are normalized. HTTP paths, packet payloads, files, PCAP data, SSH metadata and unreviewed nested EVE fields are discarded. Unknown EVE event types are skipped. Invalid UTF-8, oversized lines and invalid selected records are skipped and counted in local status. Suricata alert priority affects KingsGuard's alert severity but does not prove compromise or identify an actor.

KingsGuard requires HTTPS for non-loopback gateways, disables redirects and environment-proxy inheritance, signs exact request bytes, validates complete server acknowledgements, rejects replays, and scopes every event to the sensor's single authorized asset. The hub's signed heartbeat counters are operational claims from the sensor and are not independent proof of source completeness.

## Limitations

- This Linux service and Suricata sensor have not yet completed a live Linux distribution qualification or real home-router mirror test.
- The release archive is source code and is not code-signed. It requires Python package-index connectivity during installation for its hash-verified Linux wheels.
- Network visibility is limited to traffic delivered to Suricata's monitored interface.
- TLS usually exposes metadata rather than application contents.
- Suricata rules and EVE configuration remain administrator-managed.
- The Windows desktop GUI can authorize and pair a network sensor, but service installation and start/stop currently use the Linux host's systemd controls.
- The current pairing token is single-use. For a lost key or service identity change, revoke the sensor and enroll a replacement. Rotation workflow for this Linux package should be validated before operational use.

## Automated checks

From `backend/`, run `python -m pytest tests/test_suricata_sensor_service.py tests/test_suricata_adapter.py tests/test_telemetry_spool.py`. Tests use synthetic EVE lines and temporary files. They do not start Suricata or capture live traffic.

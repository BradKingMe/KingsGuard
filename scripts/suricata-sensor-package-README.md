# KingsGuard Suricata sensor package

This archive installs the KingsGuard passive Suricata EVE sensor on an authorized Linux host. It includes only the sensor's Python modules, its pinned runtime dependencies, and the systemd installer. It does not include the KingsGuard dashboard, database, Windows capture code, credentials, or packet payloads.

## Requirements

- Linux with systemd
- Python 3.12 with virtual-environment support. On Ubuntu, install `python3.12-venv` if needed.
- Suricata installed from a trusted operating-system package source
- Suricata EVE JSON output at `/var/log/suricata/eve.json`
- A `suricata` group that grants read-only access to that file
- HTTPS connectivity to the KingsGuard hub and access to the configured Python package index during installation

Extract the archive and run the installer from its directory.

```bash
tar -xzf KingsGuard-Suricata-Sensor-*.tar.gz
cd KingsGuard-Suricata-Sensor-*
sudo bash scripts/install_suricata_sensor.sh
```

Pair using the one-time token from the KingsGuard asset inventory. The command prompts for the token without echoing it.

```bash
sudo /opt/kingsguard-suricata/venv/bin/kingsguard-suricata-sensor pair \
  --api-url https://home-hub.example:8443 \
  --sensor-id home-suricata-01 \
  --asset-id home-network-sensor
```

Add `--ca-bundle /absolute/path/to/home-ca.pem` for a private certificate authority. Then start the service.

```bash
sudo systemctl enable --now kingsguard-suricata-sensor
sudo systemctl status kingsguard-suricata-sensor
```

The service runs as an unprivileged `kingsguard` account. It reads Suricata EVE metadata and forwards an allowlisted subset to the configured hub. It does not configure Suricata, capture packets itself, scan networks, or block traffic. See the full project `SURICATA_SENSOR.md` for telemetry scope, operation, and limitations.

## Integrity

Verify the release checksum before extraction. The `.sha256` file is distributed beside the archive.

```bash
sha256sum -c KingsGuard-Suricata-Sensor-*.tar.gz.sha256
```

This development package is not code-signed. Obtain the archive and checksum through a trusted channel.

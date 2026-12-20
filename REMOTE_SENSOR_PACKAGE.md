# KingsGuard remote Windows sensor package

The standalone package installs the existing KingsGuard Windows Event Log collector as the `KingsGuardRemoteSensor` Windows service. It forwards only selected, allowlisted host event fields to the paired KingsGuard gateway over HTTPS. It does not scan the network, inspect packet payloads, change firewall policy, quarantine files, or contain incidents.

## Install

1. In the KingsGuard desktop console, create and authorize one Windows endpoint/server asset, enroll one sensor scoped to it, then issue a one-time token with **Pair remote endpoint**. The token expires after 20 minutes and is shown once.
2. Distribute `KingsGuard-Windows-Sensor-0.1.0.zip` to that endpoint through the organization's trusted software-distribution channel. Verify `SHA256SUMS.txt` against the checksum published by the person or release channel that supplied the package. Development builds are unsigned; do not run a package from an untrusted source.
3. Extract the archive, open an elevated PowerShell session, and run `Install-KingsGuardSensor.ps1`. Enter the HTTPS gateway origin and the sensor/asset IDs shown in KingsGuard. Select approved event channels; the default is `Security,System`. The one-time token prompt is hidden. The pairing key is stored with Windows machine DPAPI under `%ProgramData%\KingsGuardRemoteSensor`, accessible only to SYSTEM and Administrators.
4. Check **Asset inventory → Sensor connectivity** for a signed heartbeat. Windows Services can be used to stop or start `KingsGuardRemoteSensor`; a stopped service does not collect. The local service status is in `%ProgramData%\KingsGuardRemoteSensor\status\service-status.json` and contains no key or event contents.

The service runs as LocalSystem in this pilot to read the selected Windows channels reliably. It has no KingsGuard login token, response permissions, arbitrary command interface, or network packet-capture mode. Approve deployment to the endpoint and source channels through your normal change process.

## Update, re-pair, and remove

Extract the new package and run `Install-KingsGuardSensor.ps1` as administrator to update the service binary. An existing valid configuration is retained; normal updates do not request or reissue a token. To replace a credential or change endpoint scope, issue a fresh pairing token and run with `-Reconfigure`. That operation replaces the saved configuration and restarts the service.

Run `Uninstall-KingsGuardSensor.ps1` as administrator to stop and remove the service and program files. The encrypted local outbox, cursor, and machine-protected key are retained by default. Add `-PurgeLocalData` and type `PURGE` at its confirmation prompt to remove those local files. Revoke the sensor in the KingsGuard console separately; uninstalling an endpoint cannot revoke its server identity.

## Hosted Windows Actions lifecycle qualification

The windows-remote-sensor-lifecycle.yml workflow builds the package on a clean, disposable Windows runner, enrolls a throwaway sensor against a loopback-only HTTPS test gateway, verifies signed heartbeats, and exercises service stop/start, same-version update, default data retention on uninstall, and reinstall from retained configuration. The test uses no production credentials or production gateway. The test gateway validates the one-use token and HMAC but discards event bodies and prints no credentials or telemetry.

The real lifecycle runner requires the expected workflow identity, a hosted Windows Actions environment, administrator rights, an explicit workflow-only opt-in, and empty KingsGuard service/data/install paths. It refuses to run on a developer PC or overwrite an existing KingsGuard installation. The service lifecycle passed once on a disposable hosted Windows runner, covering pairing, signed heartbeat, stop/start, same-version update, retained-config reinstall and uninstall. This qualification does not validate a customer gateway, trusted code signing, reboot behavior, previous-version upgrade, least-privilege service identity or independent security review.

## Collection and limits

Windows Security and System are the default sources. Sysmon, Defender Operational, and the existing standard Windows Firewall log are optional and require owner approval/configuration. Process command lines are excluded. Collection is host-level and uses the existing normalizer, fixed event allowlist, signed sensor transport, bounded encrypted outage outbox, and deterministic detection pipeline. Heartbeats report queue health but are sensor-reported and can be forged by a compromised endpoint.

This package is an unsigned development pilot. The repository's protected Windows signing workflow still requires an organization-owned code-signing certificate and a verified release run. The package is not a complete antivirus, EDR replacement, network-wide Wireshark equivalent, or automatic blocking system. See [WINDOWS_SENSOR.md](WINDOWS_SENSOR.md), [SECURITY.md](SECURITY.md), and [THREAT_MODEL.md](THREAT_MODEL.md).

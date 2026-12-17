import base64
import os
import tempfile
from pathlib import Path

from sentinel.remote_sensor_service import RemoteSensorConfig, read_config, unprotect_sensor_secret, write_config
from sentinel.windows_sensor_service import protect_sensor_secret


def main():
    if os.name != "nt":
        raise SystemExit("Remote sensor machine DPAPI verification requires Windows.")
    secret = "remote-sensor-dpapi-round-trip-secret-0123456789"
    protected = protect_sensor_secret(secret)
    if secret in protected:
        raise SystemExit("Machine DPAPI output unexpectedly contains plaintext.")
    config = RemoteSensorConfig(
        version=1,
        generation=1,
        api_url="https://gateway.example.test:8443",
        sensor_id="dpapi_sensor",
        asset_id="dpapi_asset",
        protected_secret=protected,
        channels=["Security"],
        include_firewall_log=False,
    )
    with tempfile.TemporaryDirectory(prefix="kg-remote-dpapi-") as directory:
        target = Path(directory) / "sensor.json"
        write_config(target, config)
        encoded = target.read_text(encoding="utf-8")
        if secret in encoded:
            raise SystemExit("Remote sensor configuration contains plaintext credential data.")
        restored = read_config(target)
        if restored is None or unprotect_sensor_secret(restored.protected_secret) != secret:
            raise SystemExit("Machine DPAPI credential round trip failed.")
        raw = bytearray(base64.b64decode(protected))
        raw[len(raw) // 2] ^= 0x01
        tampered = config.model_copy(update={"protected_secret": base64.b64encode(raw).decode("ascii")})
        tampered_path = Path(directory) / "tampered.json"
        write_config(tampered_path, tampered)
        try:
            unprotect_sensor_secret(read_config(tampered_path).protected_secret)
        except (RuntimeError, ValueError, OSError):
            pass
        else:
            raise SystemExit("Tampered machine DPAPI credential was accepted.")
    print("KG_REMOTE_SENSOR_DPAPI_OK")


if __name__ == "__main__":
    main()

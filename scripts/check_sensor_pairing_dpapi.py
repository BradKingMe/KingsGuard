"""Verify Windows DPAPI credential persistence without exposing real credentials."""

import os
import secrets
import tempfile
from pathlib import Path

from sentinel.windows_sensor import load_sensor_credential, save_sensor_credential


def main():
    if os.name != "nt":
        raise SystemExit("This check requires Windows DPAPI")
    sensor_id = "dpapi-check-sensor"
    asset_id = "dpapi-check-asset"
    secret = secrets.token_urlsafe(48)
    with tempfile.TemporaryDirectory(prefix="kingsguard-pairing-check-") as temporary:
        path = Path(temporary) / "sensor.credential"
        save_sensor_credential(path, sensor_id, asset_id, secret)
        ciphertext = path.read_bytes()
        if secret.encode() in ciphertext:
            raise AssertionError("Credential was written without DPAPI protection")
        if load_sensor_credential(path, sensor_id, asset_id) != secret:
            raise AssertionError("Current-user DPAPI could not reload the sensor credential")
        try:
            load_sensor_credential(path, sensor_id, "different-asset")
        except RuntimeError:
            pass
        else:
            raise AssertionError("Credential scope was not bound to its asset")
    print("Windows DPAPI sensor credential verification passed.")


if __name__ == "__main__":
    main()

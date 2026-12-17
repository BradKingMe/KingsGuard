#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this installer with sudo so it can create the service account and protected directories." >&2
  exit 1
fi
if [[ "$(uname -s)" != "Linux" ]]; then
  echo "The continuous Suricata sensor installer supports Linux only." >&2
  exit 1
fi

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
package_root="$(cd -- "${script_dir}/.." && pwd)"
backend_dir="${package_root}/backend"
sensor_app_dir="${package_root}/app"
sensor_requirements="${package_root}/requirements.lock.txt"
package_mode="false"
if [[ -d "${sensor_app_dir}/sentinel" && -f "${sensor_requirements}" ]]; then
  package_mode="true"
elif [[ ! -d "${backend_dir}/sentinel" ]]; then
  echo "KingsGuard sensor source was not found. Extract the release archive or run this script from the project checkout." >&2
  exit 1
fi
python="$(command -v python3.12 || true)"
if [[ -z "${python}" ]]; then
  echo "Python 3.12 is required. Install it, then rerun this script." >&2
  exit 1
fi
if ! "${python}" -c 'import ensurepip, venv' >/dev/null 2>&1; then
  echo "Python 3.12 virtual-environment support is required." >&2
  echo "On Ubuntu, install it with: sudo apt install python3.12-venv" >&2
  exit 1
fi
if ! getent group suricata >/dev/null; then
  echo "The Suricata 'suricata' group was not found. Install and configure Suricata first." >&2
  exit 1
fi
if [[ ! -f /var/log/suricata/eve.json ]]; then
  echo "Suricata EVE output was not found at /var/log/suricata/eve.json." >&2
  echo "Configure Suricata in passive IDS mode and enable EVE JSON output before pairing." >&2
  exit 1
fi

getent group kingsguard >/dev/null || groupadd --system kingsguard
if id kingsguard >/dev/null 2>&1; then
  usermod --gid kingsguard --groups suricata kingsguard
else
  useradd --system --gid kingsguard --groups suricata --home-dir /var/lib/kingsguard-suricata --shell /usr/sbin/nologin kingsguard
fi

install -d --owner=root --group=kingsguard --mode=2750 /etc/kingsguard
install -d --owner=kingsguard --group=kingsguard --mode=0700 /var/lib/kingsguard-suricata
install -d --owner=root --group=root --mode=0755 /opt/kingsguard-suricata
"${python}" -m venv /opt/kingsguard-suricata/venv
if [[ "${package_mode}" == "true" ]]; then
  /opt/kingsguard-suricata/venv/bin/python -m pip install \
    --disable-pip-version-check --no-cache-dir --require-hashes --only-binary=:all: \
    --requirement "${sensor_requirements}"
  install -d --owner=root --group=root --mode=0755 /opt/kingsguard-suricata/app
  cp -a -- "${sensor_app_dir}/sentinel" /opt/kingsguard-suricata/app/
  chown -R root:root /opt/kingsguard-suricata/app
  find /opt/kingsguard-suricata/app -type d -exec chmod 0755 {} +
  find /opt/kingsguard-suricata/app -type f -exec chmod 0644 {} +
  cat > /opt/kingsguard-suricata/kingsguard-suricata-sensor <<'PYTHON_LAUNCHER'
#!/opt/kingsguard-suricata/venv/bin/python
import sys

sys.path.insert(0, "/opt/kingsguard-suricata/app")
from sentinel.suricata_sensor_service import main

if __name__ == "__main__":
    raise SystemExit(main())
PYTHON_LAUNCHER
  install -o root -g root -m 0755 \
    /opt/kingsguard-suricata/kingsguard-suricata-sensor \
    /opt/kingsguard-suricata/venv/bin/kingsguard-suricata-sensor
  rm -f -- /opt/kingsguard-suricata/kingsguard-suricata-sensor
else
  /opt/kingsguard-suricata/venv/bin/python -m pip install \
    --disable-pip-version-check --no-cache-dir "${backend_dir}"
fi
install -o root -g root -m 0644 "${script_dir}/kingsguard-suricata-sensor.service" /etc/systemd/system/kingsguard-suricata-sensor.service
systemctl daemon-reload

if ! runuser -u kingsguard -- test -r /var/log/suricata/eve.json; then
  echo "The kingsguard service account cannot read EVE output." >&2
  echo "Grant read-only access through the Suricata group and rerun the installer." >&2
  exit 1
fi

echo "KingsGuard Suricata sensor installed. It has not been paired or started."
echo "Pair it with the one-time token generated for the authorized network sensor in KingsGuard."
echo "Then enable it with: systemctl enable --now kingsguard-suricata-sensor"

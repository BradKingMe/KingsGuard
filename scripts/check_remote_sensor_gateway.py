"""Validate the optional remote sensor gateway before publishing its private HTTPS port."""

import os
import sys
from pathlib import Path

from dotenv import dotenv_values

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "backend"))
from sentinel.remote_gateway import REQUIRED_SETTINGS, validate_gateway_settings  # noqa: E402


def main():
    values = dotenv_values(PROJECT_ROOT / ".env")
    settings = {name: os.environ.get(name) or values.get(name) for name in REQUIRED_SETTINGS}
    try:
        validate_gateway_settings(settings)
    except ValueError as exc:
        print(f"Remote sensor gateway configuration invalid: {exc}", file=sys.stderr)
        return 2
    print("REMOTE_SENSOR_GATEWAY_CONFIG_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

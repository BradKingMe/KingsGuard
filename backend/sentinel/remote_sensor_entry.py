"""Frozen entry point for the standalone remote Windows sensor package."""

import json
import os
import sys


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Select --remote-sensor-service or --windows-sensor")
    mode, *args = sys.argv[1:]
    if mode == "--remote-sensor-service":
        from sentinel.remote_sensor_service import main as service_main

        service_main(args)
    elif mode == "--windows-sensor":
        if os.environ.get("SENTINEL_SENSOR_SERVICE_STATUS") == "1":
            print(json.dumps({"status": "starting", "phase": "entrypoint"}, separators=(",", ":")), flush=True)
        from sentinel.windows_sensor import main as sensor_main

        sensor_main(args)
    elif mode == "--version":
        print("KingsGuard Windows Sensor Agent 0.1.0")
    else:
        raise SystemExit("Unsupported remote sensor mode")


if __name__ == "__main__":
    main()

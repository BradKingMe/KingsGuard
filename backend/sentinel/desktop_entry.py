"""PyInstaller entry point for the desktop runtime and its fixed sensor helpers."""

import sys


def main():
    if len(sys.argv) < 2:
        raise SystemExit("A KingsGuard runtime mode is required")
    mode, *args = sys.argv[1:]
    if mode == "--desktop-runtime":
        from sentinel.desktop_runtime import main as runtime_main

        runtime_main(args)
    elif mode == "--windows-sensor":
        from sentinel.windows_sensor import main as sensor_main

        sensor_main(args)
    elif mode == "--network-sensor":
        from sentinel.network_sensor import main as sensor_main

        sensor_main(args)
    elif mode == "--sensor-service":
        from sentinel.windows_sensor_service import main as service_main

        service_main(["--service", *args])
    elif mode == "--install-sensor-service":
        from sentinel.windows_sensor_service import main as service_main

        service_main(["--install", *args])
    elif mode == "--uninstall-sensor-service":
        from sentinel.windows_sensor_service import main as service_main

        service_main(["--uninstall", *args])
    elif mode == "--validate-sensor-service-config":
        from sentinel.windows_sensor_service import main as service_main

        service_main(["--validate-config", *args])
    elif mode == "--sensor-service-worker":
        from sentinel.windows_sensor_service import main as service_main

        service_main(["--worker", *args])
    else:
        raise SystemExit("Unsupported KingsGuard runtime mode")


if __name__ == "__main__":
    main()

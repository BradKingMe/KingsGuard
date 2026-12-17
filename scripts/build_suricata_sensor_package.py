"""Build a minimal, checksummed source package for the Linux Suricata sensor."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_FILES = (
    "__init__.py",
    "suricata_sensor_service.py",
    "schemas.py",
    "telemetry_spool.py",
    "sensor_transport.py",
    "adapters/__init__.py",
    "adapters/suricata.py",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def add_deterministic(tar: tarfile.TarFile, path: Path, archive_name: str) -> None:
    info = tar.gettarinfo(str(path), arcname=archive_name)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    info.mode = 0o755 if archive_name.endswith(".sh") else 0o644
    with path.open("rb") as stream:
        tar.addfile(info, stream)


def build(output_dir: Path) -> tuple[Path, Path]:
    project = json.loads((ROOT / "desktop" / "package.json").read_text(encoding="utf-8"))
    version = project["version"]
    if not isinstance(version, str) or not version.replace(".", "").isdigit():
        raise ValueError("Desktop package version must be a numeric dotted version")

    sensor_root = ROOT / "backend" / "sentinel"
    required = [sensor_root / relative for relative in PACKAGE_FILES]
    required += [
        ROOT / "backend" / "sensor_package" / "requirements.lock.txt",
        ROOT / "scripts" / "install_suricata_sensor.sh",
        ROOT / "scripts" / "kingsguard-suricata-sensor.service",
        ROOT / "scripts" / "suricata-sensor-package-README.md",
    ]
    missing = [str(path.relative_to(ROOT)) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError("Required sensor package files are missing: " + ", ".join(missing))

    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / f"KingsGuard-Suricata-Sensor-{version}.tar.gz"
    checksum = Path(str(archive) + ".sha256")
    top = f"KingsGuard-Suricata-Sensor-{version}"

    with tempfile.TemporaryDirectory(prefix="kg-suricata-package-") as temporary:
        stage = Path(temporary) / top
        (stage / "app" / "sentinel" / "adapters").mkdir(parents=True)
        (stage / "scripts").mkdir()
        (stage / "requirements.lock.txt").write_bytes(
            (ROOT / "backend" / "sensor_package" / "requirements.lock.txt").read_bytes()
        )
        (stage / "README.md").write_bytes((ROOT / "scripts" / "suricata-sensor-package-README.md").read_bytes())
        for relative in PACKAGE_FILES:
            destination = stage / "app" / "sentinel" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((sensor_root / relative).read_bytes())
        for name in ("install_suricata_sensor.sh", "kingsguard-suricata-sensor.service"):
            (stage / "scripts" / name).write_bytes((ROOT / "scripts" / name).read_bytes())

        manifest = {
            "product": "KingsGuard Suricata sensor",
            "version": version,
            "platform": "linux-source",
            "files": {
                str(path.relative_to(stage)).replace("\\", "/"): sha256(path)
                for path in sorted(stage.rglob("*"))
                if path.is_file()
            },
        }
        (stage / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        temporary_archive = Path(temporary) / archive.name
        with temporary_archive.open("wb") as raw:
            import gzip

            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                    for path in sorted(stage.rglob("*")):
                        if path.is_file():
                            add_deterministic(tar, path, f"{top}/{path.relative_to(stage).as_posix()}")
        archive.write_bytes(temporary_archive.read_bytes())

    checksum.write_text(f"{sha256(archive)}  {archive.name}\n", encoding="ascii")
    return archive, checksum


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist" / "sensor-package")
    args = parser.parse_args()
    archive, checksum = build(args.output_dir.resolve())
    print(f"Package: {archive}")
    print(f"SHA-256: {sha256(archive)}")
    print(f"Checksum file: {checksum}")


if __name__ == "__main__":
    main()

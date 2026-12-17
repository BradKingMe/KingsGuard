import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER_PATH = ROOT / "scripts" / "build_suricata_sensor_package.py"
SPEC = importlib.util.spec_from_file_location("sensor_package_builder", BUILDER_PATH)
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


def test_sensor_archive_is_minimal_checksummed_and_reproducible(tmp_path):
    first_archive, first_checksum = builder.build(tmp_path / "first")
    second_archive, _second_checksum = builder.build(tmp_path / "second")
    assert first_archive.read_bytes() == second_archive.read_bytes()
    digest = hashlib.sha256(first_archive.read_bytes()).hexdigest()
    assert first_checksum.read_text(encoding="ascii") == f"{digest}  {first_archive.name}\n"

    with tarfile.open(first_archive, "r:gz") as archive:
        files = {member.name for member in archive.getmembers() if member.isfile()}
        top = first_archive.name.removesuffix(".tar.gz")
        manifest_path = f"{top}/MANIFEST.json"
        manifest = json.load(archive.extractfile(manifest_path))
        expected = {f"{top}/app/sentinel/{relative}" for relative in builder.PACKAGE_FILES} | {
            f"{top}/requirements.lock.txt",
            f"{top}/README.md",
            f"{top}/scripts/install_suricata_sensor.sh",
            f"{top}/scripts/kingsguard-suricata-sensor.service",
            manifest_path,
        }
        assert files == expected
        assert manifest["platform"] == "linux-source"
        assert set(manifest["files"]) == {name.removeprefix(f"{top}/") for name in files - {manifest_path}}
        for relative, expected_digest in manifest["files"].items():
            assert hashlib.sha256(archive.extractfile(f"{top}/{relative}").read()).hexdigest() == expected_digest

    assert not any(".env" in name or "tests/" in name or "frontend/" in name for name in files)

    extract_root = tmp_path / "extracted"
    extract_root.mkdir()
    with tarfile.open(first_archive, "r:gz") as archive:
        archive.extractall(extract_root, filter="data")
    package_root = extract_root / top / "app"
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    smoke = subprocess.run(
        [
            sys.executable,
            "-c",
            "from sentinel.suricata_sensor_service import main; print('SURICATA_SENSOR_IMPORT_OK')",
        ],
        cwd=package_root,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    assert smoke.returncode == 0, smoke.stderr
    assert "SURICATA_SENSOR_IMPORT_OK" in smoke.stdout


def test_sensor_dependency_lock_is_hash_pinned():
    lock = (ROOT / "backend" / "sensor_package" / "requirements.lock.txt").read_text(encoding="utf-8")
    assert "--hash=sha256:" in lock
    for dependency in ("cryptography==", "httpx==", "pydantic=="):
        assert dependency in lock


def test_sensor_installer_supports_release_package_and_source_checkout():
    installer = (ROOT / "scripts" / "install_suricata_sensor.sh").read_text(encoding="utf-8")
    assert 'sensor_app_dir="${package_root}/app"' in installer
    assert "--require-hashes --only-binary=:all:" in installer
    assert "import ensurepip, venv" in installer
    assert "sudo apt install python3.12-venv" in installer
    assert 'backend_dir="${package_root}/backend"' in installer
    assert "sensor source was not found" in installer

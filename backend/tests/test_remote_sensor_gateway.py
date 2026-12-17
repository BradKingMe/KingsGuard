from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from sentinel.config import Settings
from sentinel.remote_gateway import validate_gateway_settings

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def gateway_material(tmp_path, *, hostname="gateway.example.test", expired=False):
    project_root = tmp_path / "repo"
    project_root.mkdir(parents=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=2)
    not_after = now - timedelta(days=1) if expired else now + timedelta(days=30)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "gateway-chain.pem"
    key_path = tmp_path / "gateway-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    settings = {
        "SENTINEL_SENSOR_BIND_IP": "192.168.1.10",
        "SENTINEL_SENSOR_ALLOWED_ORIGIN": f"https://{hostname}:8443",
        "SENTINEL_SENSOR_TLS_CERT_FILE": str(cert_path),
        "SENTINEL_SENSOR_TLS_KEY_FILE": str(key_path),
    }
    return project_root, settings, key


def test_remote_gateway_configuration_requires_tls_origins_and_secure_cookies():
    base = {"audit_key": "test-audit-key-" + "a" * 48, "secret_key": "test-secret-key-" + "b" * 48}
    with pytest.raises(ValidationError, match="requires secure cookies"):
        Settings(remote_sensor_gateway=True, secure_cookies=False, **base)
    with pytest.raises(ValidationError, match="requires HTTPS origins"):
        Settings(
            remote_sensor_gateway=True,
            secure_cookies=True,
            allowed_origins=["https://gateway.example.test/path"],
            **base,
        )

    configured = Settings(
        remote_sensor_gateway=True,
        secure_cookies=True,
        allowed_origins=["https://gateway.example.test:8443"],
        **base,
    )
    assert configured.remote_sensor_gateway is True


def test_compose_remote_gateway_is_tls_only_privately_bound_and_keeps_api_internal():
    base = yaml.safe_load((PROJECT_ROOT / "compose.yaml").read_text(encoding="utf-8"))
    overlay = yaml.safe_load((PROJECT_ROOT / "compose.remote-sensors.yaml").read_text(encoding="utf-8"))
    gateway = overlay["services"]["sensor-gateway"]
    api_environment = overlay["services"]["api"]["environment"]
    nginx = (PROJECT_ROOT / "frontend" / "nginx.remote-sensor.conf").read_text(encoding="utf-8")

    assert "ports" not in base["services"]["api"]
    assert base["services"]["web"]["ports"] == ["127.0.0.1:8080:8080"]
    assert gateway["ports"] == ["${SENTINEL_SENSOR_BIND_IP:?Set a private IPv4 address for the gateway}:8443:8443"]
    assert "internal" in gateway["networks"]
    assert len(gateway["volumes"]) == 3
    assert all(volume.endswith(":ro") for volume in gateway["volumes"])
    assert api_environment["SENTINEL_SECURE_COOKIES"] == "true"
    assert api_environment["SENTINEL_REMOTE_SENSOR_GATEWAY"] == "true"
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in nginx
    assert "listen 8443 ssl;" in nginx
    assert "proxy_pass http://api:8000/api/;" in nginx
    assert "listen 8080" not in nginx and "listen 80" not in nginx


def test_remote_sensor_deployment_docs_explain_tls_and_private_ca():
    deployment = (PROJECT_ROOT / "DEPLOYMENT.md").read_text(encoding="utf-8")
    sensor = (PROJECT_ROOT / "WINDOWS_SENSOR.md").read_text(encoding="utf-8")

    assert "compose.remote-sensors.yaml" in deployment
    assert "private IPv4" in deployment
    assert "--ca-bundle" in sensor
    assert "retaining hostname and chain verification" in sensor


def test_gateway_preflight_accepts_private_ip_and_matching_current_certificate(tmp_path):
    project_root, settings, _key = gateway_material(tmp_path)

    assert validate_gateway_settings(settings, project_root=project_root) is True


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("SENTINEL_SENSOR_BIND_IP", "0.0.0.0", "private IPv4"),
        ("SENTINEL_SENSOR_BIND_IP", "8.8.8.8", "private IPv4"),
        ("SENTINEL_SENSOR_BIND_IP", "198.18.1.10", "private IPv4"),
        ("SENTINEL_SENSOR_ALLOWED_ORIGIN", "http://gateway.example.test:8443", "exact HTTPS origin"),
        ("SENTINEL_SENSOR_ALLOWED_ORIGIN", "https://other.example.test:8443", "subject alternative name"),
    ],
)
def test_gateway_preflight_rejects_public_binds_and_mismatched_origins(tmp_path, setting, value, message):
    project_root, settings, _key = gateway_material(tmp_path)
    settings[setting] = value

    with pytest.raises(ValueError, match=message):
        validate_gateway_settings(settings, project_root=project_root)


def test_gateway_preflight_rejects_expired_or_mismatched_private_key(tmp_path):
    project_root, settings, _key = gateway_material(tmp_path, expired=True)
    with pytest.raises(ValueError, match="not currently valid"):
        validate_gateway_settings(settings, project_root=project_root)

    project_root, settings, _key = gateway_material(tmp_path / "second")
    different_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mismatched_key_path = Path(settings["SENTINEL_SENSOR_TLS_KEY_FILE"])
    mismatched_key_path.write_bytes(
        different_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(ValueError, match="does not match"):
        validate_gateway_settings(settings, project_root=project_root)

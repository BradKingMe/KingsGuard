"""Safe preflight checks for the optional remote sensor gateway configuration."""

import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_SETTINGS = (
    "SENTINEL_SENSOR_BIND_IP",
    "SENTINEL_SENSOR_ALLOWED_ORIGIN",
    "SENTINEL_SENSOR_TLS_CERT_FILE",
    "SENTINEL_SENSOR_TLS_KEY_FILE",
)
RFC1918_NETWORKS = tuple(ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _matches_hostname(host, patterns):
    host = host.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if host.endswith(suffix) and host.count(".") == pattern.count("."):
                return True
    return False


def validate_gateway_settings(settings, *, project_root=PROJECT_ROOT):
    """Fail closed on non-private binds, wrong origins, expired certs or mismatched keys."""
    missing = [name for name in REQUIRED_SETTINGS if not settings.get(name)]
    if missing:
        raise ValueError("Set all required SENTINEL_SENSOR_* gateway settings in .env")

    try:
        bind_address = ipaddress.ip_address(settings["SENTINEL_SENSOR_BIND_IP"])
    except ValueError as exc:
        raise ValueError("SENTINEL_SENSOR_BIND_IP must be a private IPv4 address") from exc
    if (
        not isinstance(bind_address, ipaddress.IPv4Address)
        or not any(bind_address in network for network in RFC1918_NETWORKS)
        or bind_address.is_loopback
        or bind_address.is_link_local
        or bind_address.is_multicast
        or bind_address.is_unspecified
        or bind_address.is_reserved
    ):
        raise ValueError("SENTINEL_SENSOR_BIND_IP must be a private IPv4 address, not a wildcard or loopback")

    origin = urlsplit(settings["SENTINEL_SENSOR_ALLOWED_ORIGIN"])
    try:
        origin_port = origin.port
    except ValueError as exc:
        raise ValueError("SENTINEL_SENSOR_ALLOWED_ORIGIN must use the gateway HTTPS port 8443") from exc
    if (
        origin.scheme != "https"
        or not origin.hostname
        or origin.username
        or origin.password
        or origin.path
        or origin.query
        or origin.fragment
        or origin_port != 8443
    ):
        raise ValueError("SENTINEL_SENSOR_ALLOWED_ORIGIN must be an exact HTTPS origin on port 8443")

    cert_path = Path(settings["SENTINEL_SENSOR_TLS_CERT_FILE"]).expanduser()
    key_path = Path(settings["SENTINEL_SENSOR_TLS_KEY_FILE"]).expanduser()
    root = Path(project_root).resolve()
    try:
        resolved_key = key_path.resolve(strict=True)
        resolved_key.relative_to(root)
    except ValueError:
        pass
    except OSError as exc:
        raise ValueError(
            "SENTINEL_SENSOR_TLS_KEY_FILE must point to a readable private key outside the repository"
        ) from exc
    else:
        raise ValueError("SENTINEL_SENSOR_TLS_KEY_FILE must be stored outside the repository")
    try:
        certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
        private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise ValueError("TLS certificate and unencrypted private key must be readable PEM files") from exc

    current_time = datetime.now(timezone.utc)
    if not certificate.not_valid_before_utc <= current_time <= certificate.not_valid_after_utc:
        raise ValueError("TLS certificate is not currently valid")
    try:
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("TLS certificate must contain a subject alternative name for the gateway origin") from exc
    try:
        origin_ip = ipaddress.ip_address(origin.hostname)
    except ValueError:
        host_matches = _matches_hostname(origin.hostname, names.get_values_for_type(x509.DNSName))
    else:
        host_matches = origin_ip in names.get_values_for_type(x509.IPAddress)
    if not host_matches:
        raise ValueError("TLS certificate subject alternative name does not match the gateway origin")

    cert_public_key = certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_public_key = private_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if cert_public_key != private_public_key:
        raise ValueError("TLS certificate does not match SENTINEL_SENSOR_TLS_KEY_FILE")
    return True

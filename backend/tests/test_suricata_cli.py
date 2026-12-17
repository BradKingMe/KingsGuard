import hashlib
import hmac
import json

import pytest

from sentinel.cli import sensor_batch_sender, validate_sensor_url


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://hub.example:8443", "https://hub.example:8443"),
        ("https://192.168.1.10:8443/", "https://192.168.1.10:8443"),
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
    ],
)
def test_sensor_api_url_accepts_only_bare_secure_origins(value, expected):
    assert validate_sensor_url(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "http://hub.example:8000",
        "https://user:password@hub.example:8443",
        "https://hub.example:8443/api/events",
        "https://hub.example:8443/?token=secret",
        "https://hub.example:99999",
    ],
)
def test_sensor_api_url_rejects_insecure_or_credentialed_addresses(value):
    with pytest.raises(ValueError):
        validate_sensor_url(value)


def test_batch_sender_signs_exact_bytes_and_requires_complete_acknowledgement(capsys):
    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "queued", "accepted": 1, "duplicates": 0}

    class Client:
        def post(self, url, *, content, headers):
            self.url = url
            self.content = content
            self.headers = headers
            return Response()

    client = Client()
    secret = "sensor-secret-for-test-only-123456789"
    events = [{"id": "test-event"}]
    result = sensor_batch_sender(client, "https://hub.example:8443", "home-net-01", secret)(events)
    signed = (
        client.headers["X-Sensor-Timestamp"].encode()
        + b"."
        + client.headers["X-Sensor-Nonce"].encode()
        + b"."
        + client.content
    )

    assert client.url == "https://hub.example:8443/api/events"
    assert json.loads(client.content) == {"events": events}
    assert hmac.compare_digest(
        client.headers["X-Sensor-Signature"], hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    )
    assert result["accepted"] == 1
    assert secret not in capsys.readouterr().out


def test_batch_sender_rejects_incomplete_or_malformed_acknowledgement():
    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"status": "queued", "accepted": True, "duplicates": 0}

    class Client:
        def post(self, *_args, **_kwargs):
            return Response()

    with pytest.raises(RuntimeError, match="acknowledge every event"):
        sensor_batch_sender(Client(), "https://hub.example", "home-net-01", "a" * 40)([{"id": "one"}])

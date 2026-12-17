import argparse
import getpass
import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from .adapters.suricata import MAX_EVE_LINE_BYTES, normalize_eve_line


def validate_sensor_url(value):
    parsed = urlparse(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Sensor API URL has an invalid port") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("Sensor API URL must be a bare HTTP(S) origin without credentials")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Non-loopback sensor ingestion requires HTTPS")
    return f"{parsed.scheme}://{parsed.netloc}"


def sensor_batch_sender(client, api_url, sensor_id, secret):
    def send(events):
        raw = json.dumps({"events": events}, separators=(",", ":")).encode()
        stamp, nonce = str(int(time.time())), str(uuid4())
        signature = hmac.new(secret.encode(), stamp.encode() + b"." + nonce.encode() + b"." + raw, hashlib.sha256)
        response = client.post(
            api_url + "/api/events",
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-Sensor-Id": sensor_id,
                "X-Sensor-Timestamp": stamp,
                "X-Sensor-Nonce": nonce,
                "X-Sensor-Signature": signature.hexdigest(),
            },
        )
        response.raise_for_status()
        result = response.json()
        accepted = result.get("accepted") if isinstance(result, dict) else None
        duplicates = result.get("duplicates") if isinstance(result, dict) else None
        if (
            not isinstance(result, dict)
            or result.get("status") != "queued"
            or isinstance(accepted, bool)
            or not isinstance(accepted, int)
            or isinstance(duplicates, bool)
            or not isinstance(duplicates, int)
            or accepted < 0
            or duplicates < 0
            or accepted + duplicates != len(events)
        ):
            raise RuntimeError("KingsGuard did not acknowledge every event in the sensor batch")
        print(json.dumps(result, separators=(",", ":")))
        return result

    return send


def initialize():
    from sqlalchemy import select

    from .config import settings
    from .db import SessionLocal
    from .models import Control, User
    from .security import audit, passwords

    with SessionLocal() as db:
        for name in ("write", "worker"):
            if not db.get(Control, name):
                db.add(Control(id=name, value={}))
        db.commit()
        cfg = settings()
        if cfg.local_auth and not db.scalar(select(User).where(User.username == cfg.admin_username)):
            if len(cfg.admin_password) < 16:
                raise SystemExit("Set SENTINEL_ADMIN_PASSWORD to a unique password of at least 16 characters")
            db.add(User(username=cfg.admin_username, password_hash=passwords.hash(cfg.admin_password), role="admin"))
            audit(db, "bootstrap", "user.created", {"username": cfg.admin_username, "role": "admin"})
            db.commit()
    print("KingsGuard initialized. No telemetry or live integrations were seeded.")


def main():
    parser = argparse.ArgumentParser(prog="sentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    user = sub.add_parser("create-user")
    user.add_argument("username")
    user.add_argument("--role", choices=["viewer", "analyst", "responder", "admin"], required=True)
    file = sub.add_parser("ingest-file")
    file.add_argument("path", type=Path)
    file.add_argument("--url", default="http://127.0.0.1:8000")
    file.add_argument("--sensor", required=True)
    suricata = sub.add_parser("ingest-suricata")
    suricata.add_argument("path", type=Path, help="Suricata EVE JSON lines file")
    suricata.add_argument("--url", default="http://127.0.0.1:8000")
    suricata.add_argument("--sensor", required=True, help="Enrolled network sensor ID")
    suricata.add_argument("--asset", required=True, help="Authorized asset ID assigned to this sensor")
    suricata.add_argument("--ca-bundle", type=Path, help="Optional PEM CA bundle for a private HTTPS certificate")
    args = parser.parse_args()
    if args.command == "init":
        initialize()
    elif args.command == "create-user":
        from sqlalchemy import select

        from .db import SessionLocal
        from .models import User
        from .security import audit, passwords

        password = getpass.getpass("New user's password (minimum 16 characters): ")
        if len(password) < 16:
            raise SystemExit("Password must have at least 16 characters")
        with SessionLocal() as db:
            if db.scalar(select(User).where(User.username == args.username)):
                raise SystemExit("Username exists")
            db.add(User(username=args.username, role=args.role, password_hash=passwords.hash(password)))
            audit(db, "local-operator", "user.created", {"username": args.username, "role": args.role})
            db.commit()
        print("User created")
    elif args.command == "ingest-file":
        secret = os.environ.get("SENTINEL_SENSOR_SECRET") or getpass.getpass("Sensor signing secret: ")
        try:
            api_url = validate_sensor_url(args.url)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        with (
            args.path.open(encoding="utf-8") as source,
            httpx.Client(timeout=30, follow_redirects=False, trust_env=False) as client,
        ):
            batch = []
            send = sensor_batch_sender(client, api_url, args.sensor, secret)

            for line in source:
                if line.strip():
                    if len(line) > 16384:
                        raise SystemExit("NDJSON event exceeds 16 KiB")
                    batch.append(json.loads(line))
                if len(batch) == 100:
                    send(batch)
                    batch = []
            if batch:
                send(batch)
    elif args.command == "ingest-suricata":
        secret = os.environ.get("SENTINEL_SENSOR_SECRET") or getpass.getpass("Sensor signing secret: ")
        try:
            api_url = validate_sensor_url(args.url)
        except ValueError as exc:
            raise SystemExit(str(exc)) from None
        if args.ca_bundle is not None and not args.ca_bundle.is_file():
            raise SystemExit("CA bundle must point to an existing PEM file")
        verify = str(args.ca_bundle) if args.ca_bundle else True
        sent = 0
        unsupported = 0
        with (
            args.path.open(encoding="utf-8") as source,
            httpx.Client(timeout=30, follow_redirects=False, trust_env=False, verify=verify) as client,
        ):
            batch = []
            send = sensor_batch_sender(client, api_url, args.sensor, secret)
            line_number = 0
            while line := source.readline(MAX_EVE_LINE_BYTES + 1):
                line_number += 1
                if len(line.encode("utf-8")) > MAX_EVE_LINE_BYTES:
                    raise SystemExit(f"Suricata EVE line {line_number} exceeds the safe 64 KiB limit")
                if not line.strip():
                    continue
                try:
                    event = normalize_eve_line(line, sensor_id=args.sensor, asset_id=args.asset)
                except ValueError as exc:
                    raise SystemExit(f"Suricata EVE line {line_number} was rejected: {exc}") from None
                if event is None:
                    unsupported += 1
                    continue
                batch.append(event)
                if len(batch) == 100:
                    send(batch)
                    sent += len(batch)
                    batch = []
            if batch:
                send(batch)
                sent += len(batch)
        print(json.dumps({"events_sent": sent, "unsupported_records_skipped": unsupported}))


if __name__ == "__main__":
    main()

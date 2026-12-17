import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError
from sqlalchemy import func, select, text, update
from sqlalchemy.orm import sessionmaker

from . import models as m
from . import schemas as s
from . import windows_defender, windows_firewall
from .config import settings
from .db import SessionLocal, get_db, lock
from .ingestion import authenticate_sensor, ingest
from .intelligence import enrich, ingest_intelligence
from .investigation import evidence_for, investigate
from .local_sensor import local_sensor_manager
from .network_capture import PKTMON_INTERFACE, network_capture_manager
from .pktmon_capture import PacketMonitorUnavailable
from .response import approve, request_action, rollback
from .rules import BY_ID, RULES, rule_dict
from .security import (
    audit,
    authenticate,
    aware,
    check_origin,
    cipher,
    digest,
    passwords,
    principal,
    rate_limit,
    require,
    verify_audit,
)
from .simulation import LAB_HOSTS, SCENARIOS, generate
from .windows_sensor_service import (
    clear_service_config,
    make_service_config,
    read_service_status,
    service_paths,
    service_state,
    write_service_config,
)


@asynccontextmanager
async def app_lifespan(_application):
    if settings().desktop_mode:
        await asyncio.to_thread(start_desktop_monitoring)
    try:
        yield
    finally:
        await asyncio.gather(
            asyncio.to_thread(local_sensor_manager.shutdown),
            asyncio.to_thread(network_capture_manager.shutdown),
        )
        if settings().desktop_mode:
            await asyncio.to_thread(clear_desktop_sensor_service_config)


app = FastAPI(
    title="KingsGuard",
    version="0.1.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    redoc_url=None,
    lifespan=app_lifespan,
)
allowed_origins = list(settings().allowed_origins)
if settings().desktop_mode and settings().desktop_origin:
    allowed_origins.append(settings().desktop_origin)
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Sentinel-Request", "Authorization"],
)

SENSOR_STALE_AFTER_SECONDS = 180
LOCAL_CAPTURE_ASSET_ID = "local-windows-pc"
LOCAL_CAPTURE_SENSOR_ID = "local-pktmon"
SENSOR_PAIRING_TOKEN_MINUTES = 20


def invalidate_sensor_pairing_tokens(db, sensor_id):
    db.execute(
        update(m.SensorPairingToken)
        .where(m.SensorPairingToken.sensor_id == sensor_id, m.SensorPairingToken.consumed_at.is_(None))
        .values(expires_at=m.now())
    )


def require_remote_sensor_asset(db, sensor):
    if len(sensor.asset_ids) != 1:
        raise HTTPException(409, "Remote pairing requires a sensor scoped to exactly one asset")
    asset = db.get(m.Asset, sensor.asset_ids[0])
    if asset is None or not asset.authorized or asset.kind not in {"endpoint", "server", "network_sensor"}:
        raise HTTPException(
            409, "Remote pairing requires one currently authorized endpoint, server or network sensor asset"
        )
    return asset


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        chunks, length = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            length += len(message.get("body", b""))
            if length > 2 * 1024 * 1024:
                return await JSONResponse({"detail": "Request exceeds 2 MiB"}, status_code=413)(scope, receive, send)
            chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                break
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


app.add_middleware(BodyLimit)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if settings().desktop_mode and not request.url.path.startswith("/api/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if settings().secure_cookies:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


def record(obj):
    return {col.name: getattr(obj, col.name) for col in obj.__table__.columns}


def get_or_404(db, model, key):
    item = db.get(model, str(key))
    if item is None:
        raise HTTPException(404, "Record not found")
    return item


@app.get("/api/health")
def health(db=Depends(get_db)):
    db.execute(text("SELECT 1"))
    return {"status": "ok", "service": "KingsGuard"}


@app.post("/api/auth/login")
def login(data: s.Login, request: Request, response: Response, db=Depends(get_db)):
    check_origin(request)
    if not settings().local_auth:
        raise HTTPException(403, "Local authentication disabled; use OIDC bearer authentication")
    rate_limit(db, "login:" + (request.client.host if request.client else "unknown"), 10)
    db.commit()  # Failed credentials must still consume the rate budget.
    user = authenticate(db, data.username, data.password)
    if not user:
        audit(
            db, "unauthenticated", "auth.failed", {"username_hash": hashlib.sha256(data.username.encode()).hexdigest()}
        )
        db.commit()
        raise HTTPException(401, "Invalid username or password")
    token = secrets.token_urlsafe(48)
    db.add(
        m.SessionToken(
            token_hash=digest(token), user_id=user.id, expires_at=m.now() + timedelta(hours=settings().session_hours)
        )
    )
    audit(db, user.id, "auth.login", {})
    db.commit()
    response.set_cookie(
        "sentinel_session",
        token,
        httponly=True,
        secure=settings().secure_cookies,
        samesite="strict",
        path="/api",
        max_age=settings().session_hours * 3600,
    )
    return {"username": user.username, "role": user.role, "id": user.id}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user=Depends(principal), db=Depends(get_db)):
    token = db.get(m.SessionToken, digest(request.cookies.get("sentinel_session", "")))
    if token:
        db.delete(token)
    audit(db, user.id, "auth.logout", {})
    db.commit()
    response.delete_cookie("sentinel_session", path="/api")
    return {"status": "signed_out"}


@app.get("/api/auth/me")
def me(user=Depends(principal)):
    return user


@app.get("/api/protection/defender")
def defender_protection_status(request: Request, user=Depends(principal)):
    require_local_desktop(request)
    return windows_defender.get_status()


@app.get("/api/protection/defender/activity")
def defender_protection_activity(request: Request, user=Depends(principal)):
    require_local_desktop(request)
    return windows_defender.get_activity()


@app.post("/api/protection/defender/actions", status_code=202)
def defender_protection_action(
    data: s.DefenderActionInput,
    request: Request,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    require_local_desktop(request)
    rate_limit(db, f"defender-control:{user.id}", 3, 60)
    try:
        result = windows_defender.request_action(data.action)
    except windows_defender.DefenderControlError as exc:
        audit(db, user.id, "protection.defender.request_failed", {"action": data.action, "reason": str(exc)})
        db.commit()
        raise HTTPException(409, str(exc)) from None
    audit(db, user.id, "protection.defender.requested", {"action": data.action, "status": result["status"]})
    db.commit()
    return result


def require_local_desktop(request: Request):
    if not settings().desktop_mode:
        raise HTTPException(404, "Local desktop setup is disabled")
    try:
        remote = ipaddress.ip_address(request.client.host if request.client else "")
    except ValueError:
        remote = None
    if remote is None or not remote.is_loopback:
        raise HTTPException(403, "Setup is available only from the local desktop")


@app.get("/api/setup/status")
def desktop_setup_status(request: Request, db=Depends(get_db)):
    require_local_desktop(request)
    configured = db.scalar(select(m.User.id).limit(1)) is not None
    return {"setup_required": not configured}


@app.post("/api/setup/admin", status_code=201)
def desktop_setup_admin(data: s.FirstAdminInput, request: Request, response: Response, db=Depends(get_db)):
    require_local_desktop(request)
    check_origin(request)
    lock(db)
    if db.scalar(select(m.User.id).limit(1)) is not None:
        raise HTTPException(409, "Initial administrator setup has already completed")
    organization = db.get(m.Organization, "default")
    if organization is None:
        organization = m.Organization(id="default", name=data.organization_name)
        db.add(organization)
    else:
        organization.name = data.organization_name
    user = m.User(
        username=data.username,
        password_hash=passwords.hash(data.password),
        role="admin",
        organization_id=organization.id,
    )
    db.add(user)
    audit(db, "desktop-setup", "user.created", {"username": data.username, "role": "admin"})
    audit(
        db, "desktop-setup", "organization.configured", {"organization_id": organization.id, "name": organization.name}
    )
    token = secrets.token_urlsafe(48)
    db.add(
        m.SessionToken(
            token_hash=digest(token), user_id=user.id, expires_at=m.now() + timedelta(hours=settings().session_hours)
        )
    )
    audit(db, user.id, "auth.login", {"method": "desktop_initial_setup"})
    db.commit()
    response.set_cookie(
        "sentinel_session",
        token,
        httponly=True,
        secure=settings().secure_cookies,
        samesite="strict",
        path="/api",
        max_age=settings().session_hours * 3600,
    )
    return {"id": user.id, "username": user.username, "role": user.role}


@app.get("/api/organization")
def organization_profile(user=Depends(principal), db=Depends(get_db)):
    organization = db.get(m.Organization, user.organization_id)
    if organization is None:
        raise HTTPException(404, "Organization profile is unavailable")
    return record(organization)


@app.patch("/api/organization")
def organization_update(data: s.OrganizationNameInput, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    organization = db.get(m.Organization, user.organization_id)
    if organization is None:
        raise HTTPException(404, "Organization profile is unavailable")
    organization.name = data.name
    audit(db, user.id, "organization.renamed", {"organization_id": organization.id, "name": data.name})
    db.commit()
    return record(organization)


@app.post("/api/desktop/stop")
def desktop_stop(request: Request):
    require_local_desktop(request)
    token = request.headers.get("x-kingsguard-desktop-control", "")
    if not secrets.compare_digest(token, settings().desktop_control_token):
        raise HTTPException(403, "Desktop shutdown is not authorized")
    stop_event = getattr(request.app.state, "desktop_stop_event", None)
    if stop_event is None:
        raise HTTPException(503, "Desktop runtime control is unavailable")
    stop_event.set()
    return {"status": "stopping"}


@app.post("/api/events", status_code=202)
async def ingest_events(request: Request, db=Depends(get_db)):
    body = await request.body()
    lock(db)
    sensor = authenticate_sensor(db, request.headers, body)
    try:
        batch = s.Batch.model_validate_json(body)
    except ValidationError:
        raise HTTPException(422, "Invalid normalized event batch; see the documented schema") from None
    result = ingest(db, batch, sensor.id, sensor.asset_ids)
    db.commit()
    return result


@app.post("/api/sensors/heartbeat")
async def sensor_heartbeat(request: Request, db=Depends(get_db)):
    chunks = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > 2048:
            raise HTTPException(413, "Sensor heartbeat body exceeds the 2 KB limit")
        chunks.append(chunk)
    body = b"".join(chunks)
    if body == b"{}":
        heartbeat = s.SensorHeartbeat()
    else:
        try:
            heartbeat = s.SensorHeartbeat.model_validate_json(body)
        except ValidationError:
            raise HTTPException(
                422, "Invalid sensor heartbeat; only bounded outbox and source health fields are accepted"
            ) from None
    lock(db)
    sensor = authenticate_sensor(db, request.headers, body)
    if heartbeat.source_kind is not None:
        source_asset = db.get(m.Asset, sensor.asset_ids[0]) if len(sensor.asset_ids) == 1 else None
        if source_asset is None or not source_asset.authorized or source_asset.kind != "network_sensor":
            raise HTTPException(403, "Suricata source health requires one authorized network-sensor asset")
        for field in (
            "source_kind",
            "source_status",
            "source_records",
            "source_events",
            "source_unsupported",
            "source_rejected",
            "source_rotation_gap",
            "source_error",
        ):
            setattr(sensor, field, getattr(heartbeat, field))
        sensor.source_reported_at = m.now()
    if heartbeat.outbox_capacity_bytes is not None or heartbeat.outbox_error is not None:
        for field in (
            "outbox_events",
            "outbox_bytes",
            "outbox_capacity_bytes",
            "outbox_batches",
            "outbox_error",
        ):
            setattr(sensor, field, getattr(heartbeat, field))
        sensor.outbox_reported_at = m.now()
    db.commit()
    return {"status": "ok", "sensor_id": sensor.id, "last_seen": sensor.last_seen}


@app.get("/api/events")
def events(
    after: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    event_type: s.EventType | None = None,
    search: str = Query("", max_length=120),
    user=Depends(principal),
    db=Depends(get_db),
):
    query = select(m.Event).where(m.Event.seq > after)
    if event_type:
        query = query.where(m.Event.event_type == event_type.value)
    if search:
        # Literal contains, never an executable expression or unescaped LIKE pattern.
        query = query.where(
            m.Event.host.contains(search, autoescape=True)
            | m.Event.src_ip.contains(search, autoescape=True)
            | m.Event.user.contains(search, autoescape=True)
        )
    return [record(e) for e in db.scalars(query.order_by(m.Event.seq.desc()).limit(limit))]


@app.get("/api/overview")
def overview(user=Depends(principal), db=Depends(get_db)):
    def count(model, *where):
        return db.scalar(select(func.count()).select_from(model).where(*where))

    cutoff = m.now() - timedelta(hours=1)
    buckets = [0] * 12
    for timestamp in db.scalars(select(m.Event.received_at).where(m.Event.received_at >= cutoff)):
        index = min(11, max(0, int((aware(timestamp) - cutoff).total_seconds() // 300)))
        buckets[index] += 1
    state = db.get(m.Control, "worker")
    heartbeat = (state.value if state else {}).get("last_heartbeat")
    from datetime import datetime

    healthy = bool(heartbeat and (m.now() - datetime.fromisoformat(heartbeat)).total_seconds() < 30)
    return {
        "active_incidents": count(m.Incident, m.Incident.status != "resolved"),
        "critical_alerts": db.scalar(
            select(func.count())
            .select_from(m.Alert)
            .join(m.Incident)
            .where(m.Alert.severity == "critical", m.Incident.status != "resolved")
        ),
        "assets": count(m.Asset),
        "events": count(m.Event),
        "queue_depth": count(m.Event, m.Event.processed.is_(False)),
        "pending_actions": count(m.Action, m.Action.status.in_(["pending", "approved"])),
        "trend": buckets,
        "worker": {"healthy": healthy, "last_heartbeat": heartbeat},
        "emergency_stop": db.get(m.Control, "write").value.get("emergency_stop", False),
        "response_mode": "live_firewall"
        if db.get(m.Control, "write").value.get("live_firewall_enabled", False)
        else "simulation",
        "live_firewall_enabled": db.get(m.Control, "write").value.get("live_firewall_enabled", False),
        "live_firewall_supported": bool(settings().desktop_mode and windows_firewall.supported()),
    }


@app.get("/api/stream")
def stream(request: Request, user=Depends(principal), db=Depends(get_db)):
    factory = sessionmaker(db.bind)
    db.rollback()

    async def updates():
        previous = None
        for _ in range(600):
            if await request.is_disconnected():
                break
            with factory() as session:
                try:
                    principal(request, session)
                except HTTPException:
                    yield "event: expired\ndata: {}\n\n"
                    break
                version = session.scalar(select(func.max(m.Audit.seq))) or 0
                queue = session.scalar(select(func.count()).select_from(m.Event).where(m.Event.processed.is_(False)))
            current = (version, queue)
            if current != previous:
                yield f"id: {version}\nevent: update\ndata: {json.dumps({'version': version, 'queue_depth': queue})}\n\n"
                previous = current
            else:
                yield ": heartbeat\n\n"
            await asyncio.sleep(2)

    return StreamingResponse(updates(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


@app.get("/api/incidents")
def incidents(
    status: Literal["open", "investigating", "resolved"] | None = None, user=Depends(principal), db=Depends(get_db)
):
    query = select(m.Incident)
    if status:
        query = query.where(m.Incident.status == status)
    return [record(i) for i in db.scalars(query.order_by(m.Incident.updated_at.desc()).limit(100))]


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: UUID, user=Depends(principal), db=Depends(get_db)):
    incident = get_or_404(db, m.Incident, incident_id)
    alerts, evidence = evidence_for(db, incident.id)
    return {
        **record(incident),
        "alerts": [record(a) for a in alerts],
        "events": [record(e) for e in evidence],
        "investigations": [
            record(i)
            for i in db.scalars(
                select(m.Investigation)
                .where(m.Investigation.incident_id == incident.id)
                .order_by(m.Investigation.created_at.desc())
                .limit(10)
            )
        ],
        "feedback": [record(f) for f in db.scalars(select(m.Feedback).where(m.Feedback.incident_id == incident.id))],
        "intelligence": [record(i) for i in enrich(db, evidence)],
    }


@app.patch("/api/incidents/{incident_id}")
def incident_status(
    incident_id: UUID,
    status: Literal["open", "investigating", "resolved"],
    user=Depends(require("analyst")),
    db=Depends(get_db),
):
    lock(db)
    incident = get_or_404(db, m.Incident, incident_id)
    incident.status, incident.updated_at = status, m.now()
    audit(db, user.id, "incident.status", {"incident_id": incident.id, "status": status})
    db.commit()
    return record(incident)


@app.post("/api/incidents/{incident_id}/investigate")
def investigation(incident_id: UUID, user=Depends(require("analyst")), db=Depends(get_db)):
    return record(investigate(db, get_or_404(db, m.Incident, incident_id), user.id))


@app.post("/api/incidents/{incident_id}/feedback", status_code=201)
def feedback(incident_id: UUID, data: s.FeedbackInput, user=Depends(require("analyst")), db=Depends(get_db)):
    get_or_404(db, m.Incident, incident_id)
    item = m.Feedback(incident_id=str(incident_id), actor=user.id, **data.model_dump())
    db.add(item)
    audit(db, user.id, "incident.feedback", {"incident_id": str(incident_id), "verdict": data.verdict})
    db.commit()
    return record(item)


@app.get("/api/assets")
def assets(user=Depends(principal), db=Depends(get_db)):
    return [record(a) for a in db.scalars(select(m.Asset).order_by(m.Asset.id).limit(1000))]


@app.post("/api/assets", status_code=201)
def asset_create(data: s.AssetInput, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    item = db.get(m.Asset, data.id)
    if item:
        for key, value in data.model_dump().items():
            setattr(item, key, value)
    else:
        item = m.Asset(**data.model_dump())
        db.add(item)
    if not item.authorized:
        for sensor in db.scalars(select(m.Sensor)):
            if data.id in sensor.asset_ids:
                invalidate_sensor_pairing_tokens(db, sensor.id)
    audit(db, user.id, "asset.configured", data.model_dump())
    db.commit()
    return record(item)


@app.get("/api/sensors")
def sensors(user=Depends(principal), db=Depends(get_db)):
    current_time = m.now()
    results = []
    for sensor in db.scalars(select(m.Sensor).order_by(m.Sensor.id).limit(1000)):
        if not sensor.enabled:
            status = "revoked"
        elif sensor.last_seen is None:
            status = "pending"
        elif (current_time - sensor.last_seen).total_seconds() <= SENSOR_STALE_AFTER_SECONDS:
            status = "online"
        else:
            status = "stale"
        results.append(
            {
                "id": sensor.id,
                "asset_ids": sensor.asset_ids,
                "enabled": sensor.enabled,
                "last_seen": sensor.last_seen,
                "status": status,
                "outbox_events": sensor.outbox_events,
                "outbox_bytes": sensor.outbox_bytes,
                "outbox_capacity_bytes": sensor.outbox_capacity_bytes,
                "outbox_batches": sensor.outbox_batches,
                "outbox_error": sensor.outbox_error,
                "outbox_reported_at": sensor.outbox_reported_at,
                "source_kind": sensor.source_kind,
                "source_status": sensor.source_status,
                "source_records": sensor.source_records,
                "source_events": sensor.source_events,
                "source_unsupported": sensor.source_unsupported,
                "source_rejected": sensor.source_rejected,
                "source_rotation_gap": sensor.source_rotation_gap,
                "source_error": sensor.source_error,
                "source_reported_at": sensor.source_reported_at,
            }
        )
    return results


def local_sensor_availability(request):
    if os.name != "nt":
        return False, "Local Windows collection is available only on Windows."
    config = settings()
    if not getattr(config, "desktop_mode", False) and config.environment != "development":
        return False, "Click-to-run is disabled outside the development environment."
    try:
        client_address = ipaddress.ip_address(request.client.host if request.client else "")
    except ValueError:
        return False, "Local collection requires a local browser connection from this computer."
    if not client_address.is_loopback:
        return False, "Local collection requires a local browser connection from this computer."
    if getattr(config, "desktop_mode", False):
        state = service_state()
        if not state["installed"]:
            return (
                False,
                "The KingsGuard Windows sensor service is not installed. Reinstall KingsGuard using an administrator account.",
            )
        if state["state"] != "running":
            return (
                False,
                "The KingsGuard Windows sensor service is installed but not running. Restart Windows or repair KingsGuard.",
            )
    return True, None


def network_capture_availability(request):
    return local_sensor_availability(request)


def desktop_sensor_service_paths():
    config = settings()
    service_config, status, state = service_paths(
        config.desktop_sensor_service_config or None,
        config.desktop_sensor_service_status or None,
    )
    return service_config, status, state


def desktop_sensor_service_status():
    _config_path, status_path, _state = desktop_sensor_service_paths()
    service = service_state()
    run = read_service_status(status_path)
    if run:
        try:
            updated = datetime.fromisoformat(run["updated_at"])
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - updated.astimezone(timezone.utc)).total_seconds() > 15:
                run = None
        except (KeyError, TypeError, ValueError):
            run = None
    return {**service, "run": run}


def write_desktop_sensor_service_config(sensor, asset, *, mode, generation, channels=(), include_firewall_log=False):
    config_path, _status_path, _state = desktop_sensor_service_paths()
    secret = cipher().decrypt(sensor.secret_encrypted.encode()).decode("utf-8")
    service_config = make_service_config(
        generation=generation,
        mode=mode,
        api_url=settings().desktop_origin,
        sensor_id=sensor.id,
        asset_id=asset.id,
        secret=secret,
        channels=channels,
        include_firewall_log=include_firewall_log,
        interface_id="all" if mode == "network" else None,
    )
    write_service_config(config_path, service_config)
    return service_config


def clear_desktop_sensor_service_config():
    config_path, _status_path, _state = desktop_sensor_service_paths()
    clear_service_config(config_path)


def start_desktop_monitoring():
    with SessionLocal() as db:
        control = db.get(m.Control, "desktop_monitor")
        config = control.value if control and isinstance(control.value, dict) else {}
        if not config or config.get("auto_start_on_login") is not True:
            clear_desktop_sensor_service_config()
            return
        sensor = db.get(m.Sensor, config.get("sensor_id"))
        asset = db.get(m.Asset, config.get("asset_id"))
        if not sensor or not sensor.enabled or not asset or not asset.authorized or asset.id not in sensor.asset_ids:
            control.value = {}
            clear_desktop_sensor_service_config()
            audit(db, "desktop-runtime", "sensor.local_autostart_cleared", {"reason": "authorization_changed"})
            db.commit()
            return
        try:
            write_desktop_sensor_service_config(
                sensor,
                asset,
                mode=config.get("mode", "events"),
                generation=max(1, int(config.get("generation", 1))),
                channels=config.get("channels", []),
                include_firewall_log=config.get("include_firewall_log", False),
            )
        except (OSError, RuntimeError, ValueError, ValidationError) as exc:
            logging.getLogger("sentinel.desktop").error(
                "Saved Windows sensor configuration did not start: %s", str(exc)[:200]
            )
            audit(db, "desktop-runtime", "sensor.autostart_failed", {"sensor_id": sensor.id})
            db.commit()
            return
        audit(
            db,
            "desktop-runtime",
            "sensor.service_autostart_configured",
            {"sensor_id": sensor.id, "asset_id": asset.id, "mode": config.get("mode", "events")},
        )
        db.commit()


@app.get("/api/sensors/local")
def local_sensor_status(request: Request, user=Depends(principal)):
    available, reason = local_sensor_availability(request)
    service_run = desktop_sensor_service_status()["run"] if settings().desktop_mode else None
    runs = local_sensor_manager.status_all()
    if service_run and service_run.get("mode") == "events" and service_run.get("sensor_id"):
        metrics = service_run.get("metrics") if isinstance(service_run.get("metrics"), dict) else {}
        status = {
            "running": "running",
            "waiting_for_api": "starting",
            "failed": "failed",
            "stopped": "stopped",
        }.get(service_run.get("collector_status"), "starting")
        runs = {
            service_run["sensor_id"]: {
                "sensor_id": service_run["sensor_id"],
                "asset_id": service_run["asset_id"],
                "status": status,
                "started_at": service_run.get("started_at") or service_run.get("updated_at"),
                "channels": service_run.get("channels", []),
                "include_firewall_log": service_run.get("include_firewall_log", False),
                "outbox_events": metrics.get("outbox_events"),
                "outbox_bytes": metrics.get("outbox_bytes"),
                "outbox_capacity_bytes": metrics.get("outbox_capacity_bytes"),
                "outbox_batches": metrics.get("outbox_batches"),
                "last_send_error": metrics.get("last_send_error"),
                "outbox_error": metrics.get("outbox_error"),
                "exit_code": None,
            }
        }
    return {
        "available": available,
        "reason": reason,
        "desktop_mode": settings().desktop_mode,
        "sensor_service": bool(settings().desktop_mode and desktop_sensor_service_status()["installed"]),
        "runs": runs,
    }


@app.get("/api/network/local")
def network_capture_status(request: Request, user=Depends(principal)):
    available, reason = network_capture_availability(request)
    interfaces = []
    service = desktop_sensor_service_status() if settings().desktop_mode else None
    if available and settings().desktop_mode:
        interfaces = [dict(PKTMON_INTERFACE)]
    elif available:
        try:
            interfaces = network_capture_manager.list_interfaces()
        except PacketMonitorUnavailable as exc:
            available, reason = False, str(exc)
        except (OSError, RuntimeError, ValueError):
            available, reason = (
                False,
                "Windows Packet Monitor could not check capture permission. Restart KingsGuard with the network capture launcher.",
            )
    runs = network_capture_manager.status_all()
    run = service.get("run") if service else None
    if run and run.get("mode") == "network" and run.get("sensor_id"):
        metrics = run.get("metrics") if isinstance(run.get("metrics"), dict) else {}
        status = {
            "running": "running",
            "waiting_for_api": "starting",
            "failed": "failed",
            "stopped": "stopped",
        }.get(run.get("collector_status"), "starting")
        runs = {
            run["sensor_id"]: {
                "sensor_id": run["sensor_id"],
                "asset_id": run["asset_id"],
                "interface_id": run.get("interface_id") or PKTMON_INTERFACE["id"],
                "interface_name": PKTMON_INTERFACE["name"],
                "status": status,
                "started_at": run.get("started_at") or run.get("updated_at"),
                "packets_seen": metrics.get("packets_seen"),
                "events_forwarded": metrics.get("events_forwarded"),
                "events_coalesced": metrics.get("events_coalesced"),
                "events_queued": metrics.get("events_queued"),
                "frames_dropped": metrics.get("frames_dropped"),
                "events_dropped": metrics.get("events_dropped"),
                "events_pending_at_stop": metrics.get("events_pending_at_stop"),
                "send_attempts": metrics.get("send_attempts"),
                "send_failures": metrics.get("send_failures"),
                "last_send_error": metrics.get("last_send_error"),
                "reader_queue_depth": metrics.get("reader_queue_depth"),
                "reader_queue_high_water": metrics.get("reader_queue_high_water"),
                "reader_queue_capacity": metrics.get("reader_queue_capacity"),
                "callback_samples": metrics.get("callback_samples"),
                "callback_max_us": metrics.get("callback_max_us"),
                "dropped": metrics.get("dropped"),
                "driver_missed": metrics.get("driver_missed"),
                "error": run.get("error") or metrics.get("error"),
                "exit_code": None,
            }
        }
    return {
        "available": available,
        "reason": reason,
        "interfaces": interfaces,
        "desktop_mode": settings().desktop_mode,
        "sensor_service": bool(service and service["installed"]),
        "runs": runs,
    }


@app.post("/api/network/local/enroll")
def network_capture_enroll(
    data: s.LocalCaptureEnrollInput,
    request: Request,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    check_origin(request)
    available, reason = network_capture_availability(request)
    if not available:
        raise HTTPException(403, reason)
    if settings().desktop_mode:
        interfaces = [dict(PKTMON_INTERFACE)]
    else:
        try:
            interfaces = network_capture_manager.list_interfaces()
        except PacketMonitorUnavailable as exc:
            raise HTTPException(503, str(exc)) from None
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(503, "Windows Packet Monitor could not check capture permission") from None
    if not any(interface.get("id") == "all" for interface in interfaces):
        raise HTTPException(503, "The built-in all-adapters Packet Monitor source is unavailable")

    lock(db)
    rate_limit(db, f"network-capture-enroll:{user.id}", 3)
    asset = db.get(m.Asset, LOCAL_CAPTURE_ASSET_ID)
    if asset and (not asset.authorized or asset.kind not in {"endpoint", "server"} or asset.protected):
        raise HTTPException(
            409,
            "The reserved local capture asset ID is already in use. Resolve it in Asset inventory before setup.",
        )
    sensor = db.get(m.Sensor, LOCAL_CAPTURE_SENSOR_ID)
    if sensor and (not asset or not sensor.enabled or sensor.asset_ids != [LOCAL_CAPTURE_ASSET_ID]):
        raise HTTPException(
            409,
            "The reserved local capture sensor ID is already in use or revoked. Resolve it in Asset inventory.",
        )

    created_asset = asset is None
    created_sensor = sensor is None
    if created_asset:
        asset = m.Asset(
            id=LOCAL_CAPTURE_ASSET_ID,
            kind="endpoint",
            criticality="standard",
            authorized=True,
            protected=False,
        )
        db.add(asset)
    if created_sensor:
        secret = secrets.token_urlsafe(48)
        db.add(
            m.Sensor(
                id=LOCAL_CAPTURE_SENSOR_ID,
                secret_encrypted=cipher().encrypt(secret.encode()).decode(),
                asset_ids=[LOCAL_CAPTURE_ASSET_ID],
                enabled=True,
            )
        )
    created = created_asset or created_sensor
    if created:
        audit(
            db,
            user.id,
            "network.capture_host_enrolled",
            {"asset_id": LOCAL_CAPTURE_ASSET_ID, "sensor_id": LOCAL_CAPTURE_SENSOR_ID},
        )
    db.commit()
    return {
        "status": "ready",
        "asset_id": LOCAL_CAPTURE_ASSET_ID,
        "sensor_id": LOCAL_CAPTURE_SENSOR_ID,
        "created": created,
    }


@app.post("/api/network/local/start", status_code=202)
def network_capture_start(
    data: s.NetworkCaptureStartInput,
    request: Request,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    check_origin(request)
    available, reason = network_capture_availability(request)
    if not available:
        raise HTTPException(403, reason)
    if settings().desktop_mode:
        interfaces = [dict(PKTMON_INTERFACE)]
    else:
        try:
            interfaces = network_capture_manager.list_interfaces()
        except PacketMonitorUnavailable as exc:
            raise HTTPException(503, str(exc)) from None
    local_run = local_sensor_manager.status(data.sensor_id)
    if local_run and local_run["status"] in {"running", "stopping"}:
        raise HTTPException(409, "Stop the Windows event collector before using this sensor for packet capture")
    service_run = desktop_sensor_service_status()["run"] if settings().desktop_mode else None
    if service_run and service_run.get("collector_status") in {"running", "waiting_for_api"}:
        raise HTTPException(409, "Stop the active Windows sensor service collector before changing its source")
    sensor = get_or_404(db, m.Sensor, data.sensor_id)
    if not sensor.enabled:
        raise HTTPException(409, "This sensor has been revoked")
    if len(sensor.asset_ids) != 1:
        raise HTTPException(422, "Local capture requires a sensor scoped to exactly one authorized endpoint or server")
    asset = db.get(m.Asset, sensor.asset_ids[0])
    if not asset or not asset.authorized or asset.kind not in {"endpoint", "server"}:
        raise HTTPException(422, "The capture host must be an authorized endpoint or server")
    interface = next((item for item in interfaces if item["id"] == data.interface_id), None)
    if not interface:
        raise HTTPException(422, "Select a currently available local capture interface")
    rate_limit(db, f"network-capture-start:{user.id}", 5)
    db.commit()
    secret = cipher().decrypt(sensor.secret_encrypted.encode()).decode("utf-8")
    audit(
        db,
        user.id,
        "network.capture_start_requested",
        {
            "sensor_id": sensor.id,
            "asset_id": asset.id,
            "interface_id": interface["id"],
        },
    )
    db.commit()
    try:
        if settings().desktop_mode:
            control = db.get(m.Control, "desktop_monitor")
            if control is None:
                control = m.Control(id="desktop_monitor", value={})
                db.add(control)
            generation = int(control.value.get("generation", 0)) + 1
            write_desktop_sensor_service_config(
                sensor,
                asset,
                mode="network",
                generation=generation,
            )
            control.value = (
                {
                    "mode": "network",
                    "sensor_id": sensor.id,
                    "asset_id": asset.id,
                    "interface_id": interface["id"],
                    "auto_start_on_login": True,
                    "generation": generation,
                }
                if data.auto_start_on_login
                else {}
            )
            run = {
                "sensor_id": sensor.id,
                "asset_id": asset.id,
                "interface_id": interface["id"],
                "interface_name": interface["name"],
                "status": "starting",
                "started_at": datetime.now().astimezone().isoformat(),
            }
        else:
            run = network_capture_manager.start(
                sensor.id,
                asset.id,
                secret,
                interface["id"],
                interface["name"],
            )
    except (OSError, RuntimeError, ValueError, PacketMonitorUnavailable, ValidationError) as exc:
        audit(
            db,
            user.id,
            "network.capture_start_failed",
            {"sensor_id": sensor.id, "asset_id": asset.id, "interface_id": interface["id"]},
        )
        db.commit()
        message = (
            str(exc)
            if isinstance(exc, (RuntimeError, ValueError, PacketMonitorUnavailable))
            else "Capture could not be started"
        )
        raise HTTPException(409, message) from None
    audit(
        db,
        user.id,
        "network.capture_started",
        {
            "sensor_id": sensor.id,
            "asset_id": asset.id,
            "interface_id": interface["id"],
        },
    )
    db.commit()
    return {"status": "starting", "run": run}


@app.post("/api/network/local/{sensor_id}/stop")
def network_capture_stop(sensor_id: str, request: Request, user=Depends(require("admin")), db=Depends(get_db)):
    check_origin(request)
    available, reason = network_capture_availability(request)
    if not available:
        raise HTTPException(403, reason)
    sensor = get_or_404(db, m.Sensor, sensor_id)
    service_run = desktop_sensor_service_status()["run"] if settings().desktop_mode else None
    if settings().desktop_mode and service_run and service_run.get("sensor_id") == sensor_id:
        clear_desktop_sensor_service_config()
        run = {
            "sensor_id": sensor_id,
            "asset_id": service_run.get("asset_id"),
            "status": "stopping",
        }
        control = db.get(m.Control, "desktop_monitor")
        if control:
            control.value = {}
    else:
        run = network_capture_manager.stop(sensor_id)
    if run is None:
        raise HTTPException(404, "No locally managed packet capture exists")
    audit(db, user.id, "network.capture_stop_requested", {"sensor_id": sensor.id, "asset_id": run.get("asset_id")})
    db.commit()
    return {"status": run["status"], "run": run}


@app.post("/api/sensors/{sensor_id}/local/start", status_code=202)
def local_sensor_start(
    sensor_id: str,
    data: s.LocalSensorStartInput,
    request: Request,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    check_origin(request)
    available, reason = local_sensor_availability(request)
    if not available:
        raise HTTPException(403, reason)
    network_run = network_capture_manager.status(sensor_id)
    if network_run and network_run["status"] in {"starting", "running", "stopping"}:
        raise HTTPException(409, "Stop the packet capture before using this sensor for Windows event collection")
    service_run = desktop_sensor_service_status()["run"] if settings().desktop_mode else None
    if service_run and service_run.get("collector_status") in {"running", "waiting_for_api"}:
        raise HTTPException(409, "Stop the active Windows sensor service collector before changing its source")
    sensor = get_or_404(db, m.Sensor, sensor_id)
    if not sensor.enabled:
        raise HTTPException(409, "This sensor has been revoked")
    if len(sensor.asset_ids) != 1:
        raise HTTPException(422, "Local collection requires a sensor scoped to exactly one asset")
    asset = db.get(m.Asset, sensor.asset_ids[0])
    if not asset or not asset.authorized or asset.kind not in {"endpoint", "server"}:
        raise HTTPException(422, "The local asset must be an authorized endpoint or server")
    rate_limit(db, f"local-sensor-start:{user.id}", 5)
    db.commit()
    secret = cipher().decrypt(sensor.secret_encrypted.encode()).decode("utf-8")
    audit(
        db,
        user.id,
        "sensor.local_start_requested",
        {
            "sensor_id": sensor.id,
            "asset_id": asset.id,
            "channels": data.channels,
            "firewall_log": data.include_firewall_log,
        },
    )
    db.commit()
    try:
        if settings().desktop_mode:
            control = db.get(m.Control, "desktop_monitor")
            if control is None:
                control = m.Control(id="desktop_monitor", value={})
                db.add(control)
            generation = int(control.value.get("generation", 0)) + 1
            write_desktop_sensor_service_config(
                sensor,
                asset,
                mode="events",
                generation=generation,
                channels=data.channels,
                include_firewall_log=data.include_firewall_log,
            )
            run = {
                "sensor_id": sensor.id,
                "asset_id": asset.id,
                "status": "starting",
                "started_at": datetime.now().astimezone().isoformat(),
                "channels": data.channels,
                "include_firewall_log": data.include_firewall_log,
            }
        else:
            run = local_sensor_manager.start(sensor.id, asset.id, secret, data.channels, data.include_firewall_log)
    except (OSError, RuntimeError, ValueError, ValidationError) as exc:
        audit(db, user.id, "sensor.local_start_failed", {"sensor_id": sensor.id, "asset_id": asset.id})
        db.commit()
        message = str(exc) if isinstance(exc, (RuntimeError, ValueError)) else "The local sensor could not be started"
        raise HTTPException(409, message) from None
    audit(
        db,
        user.id,
        "sensor.local_started",
        {
            "sensor_id": sensor.id,
            "asset_id": asset.id,
            "auto_start_on_login": bool(data.auto_start_on_login and settings().desktop_mode),
        },
    )
    if settings().desktop_mode:
        control = db.get(m.Control, "desktop_monitor")
        if control is None:
            control = m.Control(id="desktop_monitor", value={})
            db.add(control)
        control.value = (
            {
                "mode": "events",
                "sensor_id": sensor.id,
                "asset_id": asset.id,
                "channels": data.channels,
                "include_firewall_log": data.include_firewall_log,
                "auto_start_on_login": True,
                "generation": generation,
            }
            if data.auto_start_on_login
            else {}
        )
    db.commit()
    return {"status": "started", "run": run}


@app.post("/api/sensors/{sensor_id}/local/stop")
def local_sensor_stop(sensor_id: str, request: Request, user=Depends(require("admin")), db=Depends(get_db)):
    check_origin(request)
    available, reason = local_sensor_availability(request)
    if not available:
        raise HTTPException(403, reason)
    sensor = get_or_404(db, m.Sensor, sensor_id)
    service_run = desktop_sensor_service_status()["run"] if settings().desktop_mode else None
    if settings().desktop_mode and service_run and service_run.get("sensor_id") == sensor.id:
        clear_desktop_sensor_service_config()
        run = {
            "sensor_id": sensor.id,
            "asset_id": service_run.get("asset_id"),
            "status": "stopping",
        }
    else:
        run = local_sensor_manager.stop(sensor.id)
    if run is None:
        raise HTTPException(404, "No locally managed sensor run exists")
    if settings().desktop_mode:
        control = db.get(m.Control, "desktop_monitor")
        if control and control.value.get("sensor_id") == sensor.id:
            control.value = {}
    audit(db, user.id, "sensor.local_stop_requested", {"sensor_id": sensor.id, "asset_ids": sensor.asset_ids})
    db.commit()
    return {"status": run["status"], "run": run}


@app.post("/api/sensors", status_code=201)
def sensor_create(data: s.SensorInput, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    if db.get(m.Sensor, data.id):
        raise HTTPException(409, "Sensor ID exists; revoke before replacing")
    if any(not db.get(m.Asset, aid) or not db.get(m.Asset, aid).authorized for aid in data.asset_ids):
        raise HTTPException(422, "Every asset must be explicitly authorized first")
    secret = secrets.token_urlsafe(48)
    db.add(m.Sensor(id=data.id, secret_encrypted=cipher().encrypt(secret.encode()).decode(), asset_ids=data.asset_ids))
    audit(db, user.id, "sensor.enrolled", {"id": data.id, "asset_ids": data.asset_ids})
    db.commit()
    return {"id": data.id, "secret": secret, "notice": "Shown once. Store in your secret manager."}


@app.post("/api/sensors/{sensor_id}/pairing-token", status_code=201)
def sensor_pairing_token(sensor_id: str, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    sensor = get_or_404(db, m.Sensor, sensor_id)
    if not sensor.enabled:
        raise HTTPException(409, "This sensor is revoked; enroll a replacement instead")
    asset = require_remote_sensor_asset(db, sensor)
    rate_limit(db, f"sensor-pairing-issue:{user.id}:{sensor.id}", 5, 3600)

    issued_at = m.now()
    expires_at = issued_at + timedelta(minutes=SENSOR_PAIRING_TOKEN_MINUTES)
    # Keep at most one outstanding credential for a sensor so re-issuing promptly
    # invalidates a link that may have been copied or sent to the wrong endpoint.
    db.execute(
        update(m.SensorPairingToken)
        .where(m.SensorPairingToken.sensor_id == sensor.id, m.SensorPairingToken.consumed_at.is_(None))
        .values(expires_at=issued_at)
    )
    token = secrets.token_urlsafe(32)
    db.add(
        m.SensorPairingToken(
            token_hash=digest(token),
            sensor_id=sensor.id,
            created_by=user.id,
            created_at=issued_at,
            expires_at=expires_at,
        )
    )
    audit(
        db,
        user.id,
        "sensor.pairing_token_issued",
        {"sensor_id": sensor.id, "asset_id": asset.id, "expires_at": expires_at.isoformat()},
    )
    db.commit()
    return {
        "sensor_id": sensor.id,
        "asset_ids": [asset.id],
        "token": token,
        "expires_at": expires_at,
        "notice": "One-time pairing token. It expires in 20 minutes and can be used once.",
    }


@app.post("/api/sensors/enroll")
def sensor_pairing_exchange(data: s.SensorPairingExchange, request: Request, db=Depends(get_db)):
    peer = request.client.host if request.client else "unknown"
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        peer_address = None
    scheme = request.url.scheme
    if scheme != "https" and not (peer_address and peer_address.is_loopback):
        raise HTTPException(400, "Sensor pairing requires HTTPS outside local loopback")

    lock(db)
    peer_digest = hmac.new(settings().secret_key.encode(), peer.encode(), hashlib.sha256).hexdigest()
    rate_limit(db, f"sensor-pairing-exchange:{peer_digest}", 120, 60)
    db.commit()  # Persist anonymous attempts even when the credential is invalid.
    lock(db)
    pairing = db.scalar(
        select(m.SensorPairingToken).where(m.SensorPairingToken.token_hash == digest(data.token)).with_for_update()
    )
    current_time = m.now()
    if pairing is None or pairing.consumed_at is not None or pairing.expires_at <= current_time:
        raise HTTPException(401, "Pairing credential is invalid, expired or already used")
    sensor = db.get(m.Sensor, pairing.sensor_id)
    if sensor is None or not sensor.enabled:
        raise HTTPException(401, "Pairing credential is invalid, expired or already used")
    try:
        asset = require_remote_sensor_asset(db, sensor)
    except HTTPException:
        raise HTTPException(401, "Pairing credential is invalid, expired or already used") from None
    if data.sensor_id != sensor.id or data.asset_id != asset.id:
        raise HTTPException(422, "Requested sensor and asset do not match the issued authorized scope")

    pairing.consumed_at = current_time
    secret = cipher().decrypt(sensor.secret_encrypted.encode()).decode("utf-8")
    audit(
        db,
        f"sensor-pairing:{sensor.id}",
        "sensor.pairing_token_redeemed",
        {"sensor_id": sensor.id, "asset_id": asset.id},
    )
    db.commit()
    return {"sensor_id": sensor.id, "asset_ids": [asset.id], "secret": secret}


@app.post("/api/sensors/{sensor_id}/rotate-secret")
def sensor_rotate_secret(
    sensor_id: str,
    data: s.SensorRotationInput,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    lock(db)
    sensor = get_or_404(db, m.Sensor, sensor_id)
    if not sensor.enabled:
        raise HTTPException(409, "This sensor is revoked; enroll a replacement instead")
    rate_limit(db, f"sensor-secret-rotation:{user.id}:{sensor.id}", 3, 3600)

    secret = secrets.token_urlsafe(48)
    sensor.secret_encrypted = cipher().encrypt(secret.encode()).decode()
    invalidate_sensor_pairing_tokens(db, sensor.id)
    sensor.last_seen = None
    for field in (
        "outbox_events",
        "outbox_bytes",
        "outbox_capacity_bytes",
        "outbox_batches",
        "outbox_error",
        "outbox_reported_at",
        "source_kind",
        "source_status",
        "source_records",
        "source_events",
        "source_unsupported",
        "source_rejected",
        "source_rotation_gap",
        "source_error",
        "source_reported_at",
    ):
        setattr(sensor, field, None)

    local_run = local_sensor_manager.stop(sensor.id)
    network_run = network_capture_manager.stop(sensor.id)
    local_stop_requested = local_run is not None or network_run is not None
    if settings().desktop_mode:
        control = db.get(m.Control, "desktop_monitor")
        control_matches = bool(
            control and isinstance(control.value, dict) and control.value.get("sensor_id") == sensor.id
        )
        service_run = desktop_sensor_service_status()["run"]
        service_matches = bool(service_run and service_run.get("sensor_id") == sensor.id)
        if control_matches or service_matches:
            try:
                clear_desktop_sensor_service_config()
            except (OSError, RuntimeError):
                db.rollback()
                audit(
                    db,
                    user.id,
                    "sensor.secret_rotation_failed",
                    {"sensor_id": sensor_id, "reason": data.reason, "failure": "local_collector_stop_failed"},
                )
                db.commit()
                raise HTTPException(
                    503, "KingsGuard could not stop the local collector; the sensor key was not rotated"
                ) from None
            if control_matches:
                control.value = {}
            local_stop_requested = True

    audit(
        db,
        user.id,
        "sensor.secret_rotated",
        {
            "sensor_id": sensor.id,
            "asset_ids": sensor.asset_ids,
            "reason": data.reason,
            "local_collection_stop_requested": local_stop_requested,
        },
    )
    db.commit()
    return {
        "sensor_id": sensor.id,
        "secret": secret,
        "invalidates_previous_secret": True,
        "local_collection_stop_requested": local_stop_requested,
        "notice": "Shown once. Update the authorized sensor now; the previous secret is no longer valid.",
    }


@app.delete("/api/sensors/{sensor_id}")
def sensor_revoke(sensor_id: str, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    sensor = get_or_404(db, m.Sensor, sensor_id)
    local_run = local_sensor_manager.stop(sensor.id)
    network_run = network_capture_manager.stop(sensor.id)
    sensor.enabled = False
    invalidate_sensor_pairing_tokens(db, sensor.id)
    if settings().desktop_mode:
        control = db.get(m.Control, "desktop_monitor")
        if control and control.value.get("sensor_id") == sensor.id:
            control.value = {}
    audit(
        db,
        user.id,
        "sensor.revoked",
        {
            "id": sensor_id,
            "local_stop_requested": local_run is not None,
            "network_capture_stop_requested": network_run is not None,
        },
    )
    db.commit()
    return {"status": "revoked"}


@app.get("/api/agent")
def agent(user=Depends(principal), db=Depends(get_db)):
    cfg = settings()
    return {
        "provider": cfg.llm_provider,
        "model": cfg.llm_model if cfg.llm_provider != "offline" else "deterministic-evidence-v1",
        "external_data_allowed": cfg.llm_external_data_allowed,
        "timeout_seconds": cfg.llm_timeout_seconds,
        "max_tokens": cfg.llm_max_tokens,
        "daily_request_budget": cfg.llm_daily_requests,
        "permissions": ["Read incident evidence projection", "Return schema-validated investigation"],
        "tools": [],
        "response_authority": "none",
        "investigations": [
            record(i) for i in db.scalars(select(m.Investigation).order_by(m.Investigation.created_at.desc()).limit(30))
        ],
    }


@app.get("/api/actions")
def actions(user=Depends(principal), db=Depends(get_db)):
    return [record(a) for a in db.scalars(select(m.Action).order_by(m.Action.created_at.desc()).limit(100))]


@app.post("/api/actions", status_code=201)
def action_create(data: s.ActionInput, user=Depends(require("analyst")), db=Depends(get_db)):
    action = request_action(db, data, user)
    db.commit()
    return record(action)


@app.post("/api/actions/{action_id}/approve")
def action_approve(action_id: UUID, user=Depends(require("responder")), db=Depends(get_db)):
    lock(db)
    action = approve(db, get_or_404(db, m.Action, action_id), user)
    db.commit()
    return record(action)


@app.post("/api/actions/{action_id}/execute")
def action_execute_firewall(action_id: UUID, request: Request, user=Depends(require("responder")), db=Depends(get_db)):
    require_local_desktop(request)
    lock(db)
    action = get_or_404(db, m.Action, action_id)
    if action.mode != "live" or action.action_type != "block_ip" or action.status != "approved":
        raise HTTPException(409, "Only a fully approved live IP block can be requested")
    if len(action.approvals) < 2 or not any(approval["role"] == "admin" for approval in action.approvals):
        raise HTTPException(403, "Live IP blocking requires two independent approvals, including an administrator")
    from .response import policy

    policy(db, action)
    recent = db.scalar(
        select(func.count())
        .select_from(m.Action)
        .where(
            m.Action.action_type == "block_ip",
            m.Action.executed_at >= m.now() - timedelta(minutes=1),
            m.Action.status.in_(["requested", "rules_verified", "rollback_requested", "expired"]),
        )
    )
    if recent >= 3:
        raise HTTPException(429, "Per-action rate limit: three Firewall requests per minute")
    active = list(
        db.scalars(select(m.Action).where(m.Action.status.in_(["requested", "rules_verified", "rollback_requested"])))
    )
    if len({item.target for item in active} | {action.target}) > 5:
        raise HTTPException(429, "Blast radius limited to five active firewall targets")
    try:
        result = windows_firewall.request_block(action.id, action.target, aware(action.expires_at))
    except (ValueError, windows_firewall.FirewallControlError) as exc:
        audit(db, user.id, "response.firewall_request_failed", {"action_id": action.id, "reason": str(exc)})
        db.commit()
        raise HTTPException(409, str(exc)) from None
    action.status = "requested"
    action.executed_at = m.now()
    action.result = result
    audit(
        db,
        user.id,
        "response.firewall_block_requested",
        {"action_id": action.id, "target": action.target, "expires_at": action.expires_at.isoformat()},
    )
    db.commit()
    return record(action)


@app.post("/api/actions/{action_id}/verify")
def action_verify_firewall(action_id: UUID, request: Request, user=Depends(require("responder")), db=Depends(get_db)):
    require_local_desktop(request)
    action = get_or_404(db, m.Action, action_id)
    allowed_statuses = {"requested", "rules_verified", "rollback_requested"}
    if action.status == "expired" and action.executed_at is not None:
        allowed_statuses.add("expired")
    if action.mode != "live" or action.action_type != "block_ip" or action.status not in allowed_statuses:
        raise HTTPException(409, "Only a requested live Firewall action can be verified")
    rate_limit(db, f"firewall-verify:{user.id}", 6, 60)
    try:
        verification = windows_firewall.verify(action.id, action.target, aware(action.expires_at))
    except (ValueError, windows_firewall.FirewallControlError) as exc:
        audit(db, user.id, "response.firewall_verification_failed", {"action_id": action.id, "reason": str(exc)})
        db.commit()
        raise HTTPException(409, str(exc)) from None

    prior_status = action.status
    action.result = {**(action.result or {}), "verification": verification}
    if verification["state"] == "rules_verified" and prior_status in {"requested", "rules_verified"}:
        action.status = "rules_verified"
    elif verification["state"] == "clear" and prior_status in {"rules_verified", "rollback_requested"}:
        action.status = "rolled_back"
        action.result["rollback_verification"] = "Both KingsGuard rules and the scheduled task are absent."
    audit(
        db,
        user.id,
        "response.firewall_state_verified",
        {
            "action_id": action.id,
            "prior_status": prior_status,
            "status": action.status,
            "observed": verification["state"],
        },
    )
    db.commit()
    return record(action)


@app.post("/api/actions/{action_id}/rollback")
def action_rollback(action_id: UUID, request: Request, user=Depends(require("responder")), db=Depends(get_db)):
    action = get_or_404(db, m.Action, action_id)
    if action.mode == "live":
        require_local_desktop(request)
        live_rollback_statuses = {"requested", "rules_verified", "rollback_requested"}
        if action.status == "expired" and action.executed_at is not None:
            live_rollback_statuses.add("expired")
        if action.status not in live_rollback_statuses:
            raise HTTPException(409, "Only a requested live Firewall action can be rolled back")
        try:
            rollback_result = {**(action.result or {}), **windows_firewall.request_rollback(action.id)}
            rollback_result.pop("verification", None)
            action.result = rollback_result
        except (ValueError, windows_firewall.FirewallControlError) as exc:
            audit(db, user.id, "response.firewall_rollback_failed", {"action_id": action.id, "reason": str(exc)})
            db.commit()
            raise HTTPException(409, str(exc)) from None
        action.status = "rollback_requested"
        audit(db, user.id, "response.firewall_rollback_requested", {"action_id": action.id})
    else:
        action = rollback(db, action, user.id)
    db.commit()
    return record(action)


@app.post("/api/emergency-stop")
def emergency_stop(data: s.StopInput, user=Depends(require("admin")), db=Depends(get_db)):
    control = lock(db)
    control.value = {**control.value, "emergency_stop": data.enabled}
    audit(db, user.id, "response.emergency_stop", data.model_dump())
    db.commit()
    return {
        "enabled": data.enabled,
        "mode": "live_firewall"
        if db.get(m.Control, "write").value.get("live_firewall_enabled", False)
        else "simulation",
    }


@app.post("/api/response/live-firewall")
def live_firewall_configure(
    data: s.LiveFirewallInput,
    request: Request,
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    require_local_desktop(request)
    control = lock(db)
    if data.enabled:
        if not windows_firewall.supported():
            raise HTTPException(409, "Windows Firewall support is unavailable on this computer")
        if control.value.get("emergency_stop", False):
            raise HTTPException(409, "Release the emergency stop before enabling live Firewall requests")
    control.value = {**control.value, "live_firewall_enabled": data.enabled}
    audit(
        db,
        user.id,
        "response.live_firewall_enabled" if data.enabled else "response.live_firewall_disabled",
        {"reason": data.reason},
    )
    db.commit()
    return {"enabled": data.enabled, "mode": "live_firewall" if data.enabled else "simulation"}


@app.get("/api/rules")
def rules(user=Depends(principal), db=Depends(get_db)):
    configs = {c.id: c for c in db.scalars(select(m.RuleConfig))}
    return [rule_dict(r, configs.get(r.id)) for r in RULES]


@app.patch("/api/rules/{rule_id}")
def rule_update(rule_id: str, data: s.RuleUpdate, user=Depends(require("admin")), db=Depends(get_db)):
    lock(db)
    if rule_id not in BY_ID:
        raise HTTPException(404, "Rule not found")
    if data.threshold is not None and BY_ID[rule_id].threshold is None:
        raise HTTPException(422, "This rule has no numeric threshold")
    config = db.get(m.RuleConfig, rule_id)
    if data.version != (config.version if config else 1):
        raise HTTPException(409, "Rule changed; reload before editing")
    before = rule_dict(BY_ID[rule_id], config)
    if not config:
        config = m.RuleConfig(id=rule_id, version=1)
        db.add(config)
    config.enabled, config.threshold, config.version = data.enabled, data.threshold, config.version + 1
    audit(
        db,
        user.id,
        "rule.updated",
        {"rule_id": rule_id, "before": before, "after": data.model_dump(), "version": config.version},
    )
    db.commit()
    return rule_dict(BY_ID[rule_id], config)


@app.get("/api/exemptions")
def exemptions(user=Depends(principal), db=Depends(get_db)):
    return [record(e) for e in db.scalars(select(m.Exemption).order_by(m.Exemption.expires_at.desc()).limit(100))]


@app.post("/api/exemptions", status_code=201)
def exemption_create(data: s.ExemptionInput, user=Depends(require("admin")), db=Depends(get_db)):
    item = m.Exemption(**data.model_dump())
    db.add(item)
    audit(db, user.id, "automation.approved", data.model_dump(mode="json"))
    db.commit()
    return record(item)


@app.get("/api/lab/scenarios")
def scenarios(user=Depends(principal)):
    return [{"id": key, **value} for key, value in SCENARIOS.items()]


@app.post("/api/lab/run/{scenario}", status_code=202)
def run_scenario(scenario: str, user=Depends(require("analyst")), db=Depends(get_db)):
    if not settings().simulation_enabled:
        raise HTTPException(403, "Simulation lab is disabled")
    if scenario not in SCENARIOS:
        raise HTTPException(404, "Scenario not found")
    rate_limit(db, "lab:" + user.id, 10)
    for host in LAB_HOSTS:
        if not db.get(m.Asset, host):
            db.add(m.Asset(id=host, authorized=True, kind="endpoint", criticality="standard"))
    db.flush()
    run_id = uuid4()
    batch = generate(scenario, run_id)
    sensor_id = "lab-" + str(run_id)
    result = ingest(db, batch, sensor_id, LAB_HOSTS, simulation=True)
    db.add(
        m.Control(
            id=str(run_id),
            value={"kind": "lab_run", "scenario": scenario, "sensor_id": sensor_id, "started_at": m.now().isoformat()},
        )
    )
    audit(db, user.id, "lab.started", {"run_id": str(run_id), "scenario": scenario})
    db.commit()
    return {**result, "run_id": str(run_id), "expected": SCENARIOS[scenario]["expected"]}


@app.get("/api/lab/runs/{run_id}")
def run_result(run_id: UUID, user=Depends(principal), db=Depends(get_db)):
    run = get_or_404(db, m.Control, run_id).value
    if run.get("kind") != "lab_run":
        raise HTTPException(404, "Lab run not found")
    evidence = list(db.scalars(select(m.Event).where(m.Event.sensor_id == run["sensor_id"])))
    ids = {e.id for e in evidence}
    # Bounded local lab view; alert evidence contains namespaced IDs unique to this run.
    alerts = [
        a
        for a in db.scalars(select(m.Alert).join(m.Incident).where(m.Incident.simulation.is_(True)))
        if ids.intersection(a.evidence_ids)
    ]
    detected = {a.rule_id for a in alerts}
    expected = set(SCENARIOS[run["scenario"]]["expected"])
    tp, fp, fn = len(detected & expected), len(detected - expected), len(expected - detected)
    complete = all(e.processed for e in evidence)
    first = min((aware(a.created_at) for a in alerts), default=None)
    received = min((aware(e.received_at) for e in evidence), default=None)
    return {
        **run,
        "complete": complete,
        "events": len(evidence),
        "detected": sorted(detected),
        "expected": sorted(expected),
        "precision": tp / (tp + fp) if detected else (1.0 if not expected else 0.0),
        "recall": tp / (tp + fn) if expected else 1.0,
        "false_positives": fp,
        "missed_rules": sorted(expected - detected),
        "time_to_detection_ms": max(0, int((first - received).total_seconds() * 1000)) if first and received else None,
        "measurement": "Rule-level results for this synthetic scenario; not real-world efficacy.",
    }


@app.get("/api/intelligence")
def intelligence(user=Depends(principal), db=Depends(get_db)):
    return [record(i) for i in db.scalars(select(m.Indicator).order_by(m.Indicator.expires_at.desc()).limit(500))]


@app.post("/api/intelligence/import")
def intelligence_import(
    document: dict,
    source: str = Query(min_length=1, max_length=120),
    user=Depends(require("admin")),
    db=Depends(get_db),
):
    lock(db)
    count = ingest_intelligence(db, document, source)
    audit(db, user.id, "intelligence.imported", {"source": source, "count": count})
    db.commit()
    return {"imported": count, "notice": "Intelligence enriches evidence; it cannot trigger containment."}


@app.patch("/api/intelligence/{indicator_id}")
def intelligence_allowlist(indicator_id: UUID, allowlisted: bool, user=Depends(require("admin")), db=Depends(get_db)):
    indicator = get_or_404(db, m.Indicator, indicator_id)
    indicator.allowlisted = allowlisted
    audit(db, user.id, "intelligence.allowlist", {"id": str(indicator_id), "allowlisted": allowlisted})
    db.commit()
    return record(indicator)


@app.get("/api/audit")
def audit_log(user=Depends(require("admin")), db=Depends(get_db)):
    return {
        "verification": verify_audit(db),
        "entries": [record(a) for a in db.scalars(select(m.Audit).order_by(m.Audit.seq.desc()).limit(100))],
    }


@app.get("/api/metrics", response_class=Response)
def metrics(user=Depends(require("admin")), db=Depends(get_db)):
    values = overview(user, db)
    body = "\n".join(
        f"sentinel_{key} {values[key]}" for key in ["events", "active_incidents", "queue_depth", "pending_actions"]
    )
    return Response(body + "\n", media_type="text/plain; version=0.0.4")


def mount_desktop_console(application, directory):
    frontend_dir = Path(directory).resolve()
    if not frontend_dir.is_dir():
        raise RuntimeError("Desktop frontend bundle is missing or unreadable")
    application.mount("/", StaticFiles(directory=frontend_dir, html=True), name="desktop-console")


if settings().desktop_mode:
    mount_desktop_console(app, settings().desktop_frontend_dir)

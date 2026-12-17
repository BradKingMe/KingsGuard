from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select

from . import windows_firewall
from .config import settings
from .db import lock
from .investigation import evidence_for
from .models import Action, Asset, Incident, now
from .security import audit, aware

OBSERVATION = {"increase_monitoring", "retrieve_logs", "enrich_ip", "inspect_auth", "generate_report"}
HIGH_IMPACT = {"block_ip", "disable_account", "isolate_network"}
TARGET_KINDS = {
    "block_ip": {"ip"},
    "disable_account": {"account", "identity"},
    "revoke_sessions": {"account", "identity"},
    "restrict_account": {"account", "identity"},
    "quarantine_endpoint": {"endpoint", "server"},
    "isolate_network": {"endpoint", "server"},
}


def policy(db, action):
    control = lock(db)
    if control.value.get("emergency_stop", False):
        raise HTTPException(409, "Emergency stop is active")
    if aware(action.expires_at) <= now():
        raise HTTPException(409, "Action has expired; submit a new request")
    asset = db.get(Asset, action.target)
    if not asset or not asset.authorized:
        raise HTTPException(403, "Target is not explicitly authorized")
    if asset.protected or asset.criticality == "critical":
        raise HTTPException(403, "Protected or critical target cannot be contained by this release")
    if action.action_type in TARGET_KINDS and asset.kind not in TARGET_KINDS[action.action_type]:
        raise HTTPException(422, "Action does not support this target type")
    if action.mode == "simulation":
        pass
    elif action.mode == "live":
        if action.action_type != "block_ip" or not control.value.get("live_firewall_enabled", False):
            raise HTTPException(403, "Live response disabled or unsupported for this action")
        if not settings().desktop_mode or not windows_firewall.supported():
            raise HTTPException(403, "Live Firewall response is available only in the supported Windows desktop")
        try:
            windows_firewall.validate_public_ip(action.target)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
    else:
        raise HTTPException(403, "No live response integration is configured")
    incident = db.get(Incident, action.incident_id)
    if not incident or incident.status == "resolved":
        raise HTTPException(409, "Incident is unavailable or resolved")
    _, events = evidence_for(db, incident.id)
    targets = {v for e in events for v in (e.host, e.user, e.src_ip, e.dst_ip) if v}
    if action.target not in targets:
        raise HTTPException(403, "Target is not present in incident evidence")
    return asset


def request_action(db, data, actor):
    control = lock(db)
    mode = (
        "live" if data.action_type == "block_ip" and control.value.get("live_firewall_enabled", False) else "simulation"
    )
    action = Action(
        incident_id=str(data.incident_id),
        action_type=data.action_type,
        target=data.target,
        reason=data.reason,
        requested_by=actor.id,
        approvals=[],
        status="pending",
        mode=mode,
        expires_at=now() + timedelta(minutes=data.duration_minutes),
    )
    policy(db, action)
    recent = db.scalar(
        select(func.count())
        .select_from(Action)
        .where(Action.requested_by == actor.id, Action.created_at >= now() - timedelta(hours=1))
    )
    if recent >= 20:
        raise HTTPException(429, "Maximum 20 action requests per actor per hour")
    db.add(action)
    db.flush()
    audit(
        db,
        actor.id,
        "response.requested",
        {"action_id": action.id, "type": action.action_type, "target": action.target, "mode": mode},
    )
    return action


def approve(db, action, actor):
    lock(db)
    if action.status != "pending":
        raise HTTPException(409, "Only pending actions can be approved")
    policy(db, action)
    if action.action_type not in OBSERVATION and actor.id == action.requested_by:
        raise HTTPException(403, "Containment requires an independent approver")
    if any(x["actor"] == actor.id for x in action.approvals):
        raise HTTPException(409, "This approver has already approved")
    approvals = action.approvals + [{"actor": actor.id, "role": actor.role, "at": now().isoformat()}]
    required = 2 if action.action_type in HIGH_IMPACT else 1
    ready = len(approvals) >= required and (required == 1 or any(x["role"] == "admin" for x in approvals))
    if ready:
        active = list(
            db.scalars(
                select(Action).where(
                    Action.status.in_(["simulated", "requested", "rules_verified", "rollback_requested"])
                )
            )
        )
        if len({a.target for a in active} | {action.target}) > 5:
            raise HTTPException(429, "Blast radius limited to five active targets")
        recent = db.scalar(
            select(func.count())
            .select_from(Action)
            .where(Action.action_type == action.action_type, Action.executed_at >= now() - timedelta(minutes=1))
        )
        if recent >= 3:
            raise HTTPException(429, "Per-action rate limit: three executions per minute")
        if action.mode == "live":
            action.status = "approved"
            action.result = {
                "adapter": "windows_firewall",
                "message": "Two independent approvals recorded. Waiting for a responder to request the Windows UAC Firewall action.",
                "intended_effect": action.action_type,
                "rollback_supported": True,
            }
        else:
            action.executed_at = now()
            action.status = "simulated"
            action.result = {
                "adapter": "simulation",
                "message": "Policy validated. No infrastructure was changed.",
                "intended_effect": action.action_type,
                "rollback_supported": True,
            }
    action.approvals = approvals
    audit(
        db,
        actor.id,
        ("response.live_approved" if action.mode == "live" else "response.simulated") if ready else "response.approved",
        {"action_id": action.id, "approvals": len(approvals), "required": required},
    )
    return action


def rollback(db, action, actor):
    lock(db)
    if action.status != "simulated":
        raise HTTPException(409, "Only an active simulation can be rolled back")
    action.status = "rolled_back"
    action.result = {**action.result, "rollback": "Simulated state cleared; no infrastructure was changed."}
    audit(db, actor, "response.rolled_back", {"action_id": action.id})
    return action


def expire_actions(db):
    for action in db.scalars(
        select(Action).where(
            Action.status.in_(
                ["pending", "simulated", "approved", "requested", "rules_verified", "rollback_requested"]
            ),
            Action.expires_at <= now(),
        )
    ):
        prior_status = action.status
        action.status = "expired"
        if action.mode == "live" and prior_status in {"requested", "rules_verified", "rollback_requested"}:
            expiration = "The temporary block TTL elapsed. Windows is expected to run the scheduled rule removal; verify the Firewall state."
        elif action.mode == "live":
            expiration = "Approval expired before a Firewall request was made; no action was requested."
        else:
            expiration = "Simulation expired; no infrastructure change"
        action.result = {**action.result, "expiration": expiration}
        audit(db, "worker", "response.expired", {"action_id": action.id})

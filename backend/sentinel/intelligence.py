import re
from datetime import datetime, timedelta
from ipaddress import ip_address

from fastapi import HTTPException
from sqlalchemy import select

from .models import Indicator, now
from .security import aware


def ingest_intelligence(db, document, source):
    """Bounded STIX 2.1 simple equality patterns and CISA KEV JSON; no feed URLs are followed."""
    candidates = []
    if document.get("type") == "bundle":
        objects = document.get("objects", [])
        if not isinstance(objects, list) or len(objects) > 1000:
            raise HTTPException(422, "STIX bundle must have at most 1000 objects")
        for obj in objects:
            if obj.get("type") != "indicator" or obj.get("revoked"):
                continue
            pattern = re.fullmatch(r"\[(ipv4-addr|ipv6-addr|domain-name):value = '([^']+)'\]", obj.get("pattern", ""))
            if not pattern:
                continue
            kind, value = pattern.groups()
            if kind != "domain-name":
                try:
                    value = str(ip_address(value))
                except ValueError:
                    raise HTTPException(422, "Invalid IP indicator") from None
            elif len(value) > 253 or not re.fullmatch(r"[A-Za-z0-9.-]+", value):
                raise HTTPException(422, "Invalid domain indicator")
            try:
                expiration = (
                    aware(datetime.fromisoformat(obj["valid_until"].replace("Z", "+00:00")))
                    if obj.get("valid_until")
                    else now() + timedelta(days=7)
                )
                confidence = int(obj.get("confidence", 50))
            except (TypeError, ValueError):
                raise HTTPException(422, "Invalid indicator validity or confidence") from None
            if not 0 <= confidence <= 100:
                raise HTTPException(422, "Confidence must be 0 to 100")
            candidates.append(
                (
                    "domain" if kind == "domain-name" else "ip",
                    value.lower(),
                    confidence,
                    min(expiration, now() + timedelta(days=30)),
                )
            )
    elif isinstance(document.get("vulnerabilities"), list):
        if len(document["vulnerabilities"]) > 5000:
            raise HTTPException(422, "KEV catalog exceeds 5000 items")
        for item in document["vulnerabilities"]:
            cve = item.get("cveID", "")
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                candidates.append(("cve", cve, 100, now() + timedelta(days=30)))
    else:
        raise HTTPException(422, "Expected STIX bundle or CISA KEV catalog")
    for kind, value, confidence, expires in candidates:
        existing = db.scalar(
            select(Indicator).where(Indicator.kind == kind, Indicator.value == value, Indicator.source == source)
        )
        if existing:
            existing.confidence, existing.expires_at = confidence, expires
        else:
            db.add(Indicator(kind=kind, value=value, source=source, confidence=confidence, expires_at=expires))
            db.flush()
    return len(candidates)


def enrich(db, events):
    values = {v for e in events for v in (e.src_ip, e.dst_ip, e.payload.get("domain")) if v}
    if not values:
        return []
    return list(
        db.scalars(
            select(Indicator)
            .where(Indicator.value.in_(values), Indicator.expires_at > now(), Indicator.allowlisted.is_(False))
            .limit(100)
        )
    )

"""Lookalike domains and mobile-app title watches for monitored brands."""

from __future__ import annotations

import socket

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Brand, Impersonation
from app.timeutil import utcnow
from app.typosquat import app_watch_titles, classify_domain, generate_candidates


def _resolves(domain: str) -> bool | None:
    try:
        with socket.create_connection((domain, 80), timeout=2):
            return True
    except OSError:
        return False


def scan_phishing(db: Session, *, resolve: bool = False, limit_per_brand: int = 20) -> dict:
    from app.collectors.lookalikes import enrich_lookalikes
    created = updated = 0
    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    for brand in brands:
        domains = list(brand.official_domains or [])
        candidates = [(value, "domain") for value in generate_candidates(brand.name, domains, limit=limit_per_brand)]
        candidates += [(title, "mobile_app") for title in app_watch_titles(brand.name)]
        for value, kind in candidates:
            if kind == "domain":
                result = classify_domain(value, brand_name=brand.name, official_domains=domains)
            else:
                result_classification = "suspicious"
                result_confidence = 0.45
                result_reason = "App-title watch for impersonation monitoring. Confirm it in the official store before any action."
                result = None
            if result is not None:
                result_classification = result.classification
                result_confidence = result.confidence
                result_reason = result.reason
            resolves = _resolves(value) if resolve and kind == "domain" else None
            if resolves and result_classification == "suspicious":
                result_confidence = min(0.9, result_confidence + 0.08)
                result_reason += " The name resolved in DNS at scan time."
            row = db.scalar(select(Impersonation).where(Impersonation.value == value))
            now = utcnow()
            if row is None:
                db.add(
                    Impersonation(
                        kind=kind,
                        value=value,
                        brand_id=brand.id,
                        classification=result_classification,
                        confidence=result_confidence,
                        reason=result_reason,
                        resolves=resolves,
                        first_seen=now,
                        last_seen=now,
                        source="typosquat-scan",
                        demo=False,
                    )
                )
                created += 1
            else:
                row.last_seen = now
                row.classification = result_classification
                row.confidence = result_confidence
                row.reason = result_reason
                row.resolves = resolves if resolves is not None else row.resolves
                if not row.brand_id:
                    row.brand_id = brand.id
                updated += 1
    live = {}
    try:
        live = enrich_lookalikes(db)
    except Exception:
        live = {"status": "error"}
    return {"created": created, "updated": updated, "brands": len(brands), "live": live}

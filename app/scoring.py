"""Persist brand risk from the last 30 days of stored intelligence."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    Brand,
    DarkWebMention,
    IOC,
    IOCSighting,
    Impersonation,
    Incident,
    RiskAssessment,
    ThreatActor,
)
from app.risk import score_brand
from app.timeutil import utcnow


def refresh_brand_risks(db: Session) -> dict:
    # Session autoflush is off, so pending incidents and impersonations must be written first.
    db.flush()
    since = utcnow() - timedelta(days=30)
    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    updated = 0
    for brand in brands:
        dark_stmt = select(func.count(DarkWebMention.id)).where(
            DarkWebMention.brand_id == brand.id,
            DarkWebMention.discovered_at >= since,
        )
        mal_stmt = select(func.count(Impersonation.id)).where(
            Impersonation.brand_id == brand.id,
            Impersonation.classification == "malicious",
            Impersonation.last_seen >= since,
        )
        sus_stmt = select(func.count(Impersonation.id)).where(
            Impersonation.brand_id == brand.id,
            Impersonation.classification == "suspicious",
            Impersonation.kind == "domain",
            Impersonation.last_seen >= since,
        )
        inc_stmt = select(func.count(Incident.id)).where(Incident.brand_id == brand.id, Incident.opened_at >= since)
        if not settings.demo_enabled:
            dark_stmt = dark_stmt.where(DarkWebMention.demo.is_(False))
            mal_stmt = mal_stmt.where(Impersonation.demo.is_(False))
            sus_stmt = sus_stmt.where(Impersonation.demo.is_(False))
            inc_stmt = inc_stmt.where(Incident.demo.is_(False))
        darkweb = db.scalar(dark_stmt) or 0
        malicious = db.scalar(mal_stmt) or 0
        suspicious = db.scalar(sus_stmt) or 0
        incidents = db.scalar(inc_stmt) or 0
        critical_iocs = db.scalar(
            select(func.count(func.distinct(IOC.id)))
            .join(IOCSighting, IOCSighting.ioc_id == IOC.id)
            .join(Incident, Incident.article_id == IOCSighting.article_id)
            .where(Incident.brand_id == brand.id, IOC.risk_level.in_(["high", "critical"]))
        ) or 0
        sophistication = 0
        actor_names = db.scalars(
            select(Incident.actor_name).where(Incident.brand_id == brand.id, Incident.actor_name != "", Incident.opened_at >= since)
        ).all()
        if actor_names:
            actors = db.scalars(select(ThreatActor).where(ThreatActor.name.in_(set(actor_names)))).all()
            if actors:
                sophistication = max(actor.sophistication for actor in actors)
        result = score_brand(
            darkweb_mentions=int(darkweb),
            malicious_domains=int(malicious),
            suspicious_domains=int(suspicious),
            incidents=int(incidents),
            critical_iocs=int(critical_iocs),
            max_actor_sophistication=int(sophistication),
        )
        row = db.scalar(
            select(RiskAssessment).where(
                RiskAssessment.subject_type == "brand",
                RiskAssessment.subject_key == brand.slug,
            )
        )
        if row is None:
            row = RiskAssessment(subject_type="brand", subject_key=brand.slug)
            db.add(row)
        row.score = result.score
        row.level = result.level
        row.explanation = result.as_dict()["factors"]
        row.calculated_at = utcnow()
        updated += 1
    return {"brands": updated}

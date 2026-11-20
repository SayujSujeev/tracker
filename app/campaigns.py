"""Tag impersonation campaigns mentioned in collected reporting."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Article, Impersonation
from app.timeutil import utcnow


def note_campaign(db: Session, article: Article, hits, profile) -> None:
    if not getattr(profile, "phishing", False):
        return
    country = profile.countries[0] if profile.countries else ""
    industry = profile.industries[0] if profile.industries else ""
    for hit in hits[:5]:
        value = f"campaign:{article.id}:{hit.brand.id}"
        if db.scalar(select(Impersonation).where(Impersonation.value == value)):
            continue
        db.add(
            Impersonation(
                kind="campaign",
                value=value,
                brand_id=hit.brand.id,
                classification="suspicious",
                confidence=max(0.5, min(0.9, hit.confidence or 0.6)),
                reason=(
                    f"News report describes an impersonation theme for {hit.brand.name}. "
                    f"Sector tag: {industry or hit.brand.sector}. {article.title[:180]}"
                )[:800],
                country=country,
                resolves=None,
                first_seen=article.published_at or utcnow(),
                last_seen=article.collected_at or utcnow(),
                source="news",
                demo=bool(article.demo),
            )
        )

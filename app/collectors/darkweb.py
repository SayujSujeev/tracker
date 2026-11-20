"""Public victim-claim feeds and analyst ingest.

Ransomware leak sites are not fetched. Onion addresses are stripped.
Password material is never stored. Victim claims stay unverified.
"""

from __future__ import annotations

import hashlib
import logging
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import fetch_json
from app.matching import match_brands
from app.models import Brand, DarkWebMention, ThreatActor
from app.pipeline import record_darkweb_incident
from app.ratelimit import RANSOM_LIMITER
from app.redact import redact, safe_url
from app.tagging import ISO2_TO_NAME, PRIORITY_INDUSTRIES, canonical_country, canonical_industry
from app.timeutil import parse_iso, utcnow

logger = logging.getLogger(__name__)

RECENT_VICTIMS = "https://api.ransomware.live/v2/recentvictims"
PUBLIC_PORTAL = "https://www.ransomware.live/"


def _external_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _resolve_actor(db: Session, name: str) -> ThreatActor | None:
    key = re.sub(r"[^a-z0-9]", "", (name or "").lower())
    if len(key) < 3:
        return None
    for actor in db.scalars(select(ThreatActor)).all():
        labels = [actor.name, *(actor.aliases or [])]
        for label in labels:
            token = re.sub(r"[^a-z0-9]", "", label.lower())
            if token and (token == key or (len(token) >= 5 and token in key)):
                return actor
    if len(name) > 40 or name.count(" ") > 3:
        return None
    actor = ThreatActor(
        name=name.strip()[:160],
        sophistication=3,
        description="Name appeared in public ransomware-victim disclosures. A claim is not confirmation of a breach.",
        motivations="Ransomware extortion",
    )
    db.add(actor)
    db.flush()
    return actor


def _industry_from_activity(activity: str) -> str:
    text = activity or ""
    mapped = canonical_industry(text)
    if mapped:
        return mapped
    lowered = text.casefold()
    if "retail" in lowered or "consumer" in lowered:
        return "retail"
    if "hotel" in lowered or "hospitality" in lowered:
        return "hospitality"
    if "restaurant" in lowered or "food" in lowered:
        return "food"
    if "pharma" in lowered:
        return "pharmacy"
    if "fashion" in lowered or "apparel" in lowered:
        return "fashion"
    return ""


def store_claim_rows(db: Session, rows, *, source_name: str) -> dict:
    if isinstance(rows, dict):
        rows = rows.get("victims") or rows.get("data") or rows.get("posts") or []
    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    stored = skipped = 0
    for item in rows:
        if not isinstance(item, dict):
            continue
        victim = redact(str(item.get("victim") or item.get("post_title") or item.get("title") or ""))[:300]
        group = str(item.get("group") or item.get("group_name") or "")[:160]
        country = canonical_country(item.get("country") or "") or ISO2_TO_NAME.get(str(item.get("country") or "").upper(), "")
        activity = str(item.get("activity") or item.get("sector") or "")
        industry = _industry_from_activity(activity)
        description = redact(str(item.get("description") or item.get("excerpt") or ""))[:500]
        discovered = parse_iso(str(item.get("discovered") or item.get("discovered_at") or "")) or utcnow()
        domain = str(item.get("domain") or "").lower().strip()
        if " " in domain or "@" in domain:
            domain = ""
        text = " ".join([victim, description, domain, activity, group])
        hits = match_brands(brands, text, threat=True)
        brand_hit = hits[0] if hits else None
        focused = settings.darkweb_scope != "all"
        relevant = bool(brand_hit) or country in ISO2_TO_NAME.values() or industry in PRIORITY_INDUSTRIES
        if focused and not relevant and source_name == "ransomware.live":
            skipped += 1
            continue
        if not victim:
            skipped += 1
            continue
        external = _external_id(group, victim, discovered.date().isoformat())
        if db.scalar(select(DarkWebMention).where(DarkWebMention.external_id == external)):
            skipped += 1
            continue
        actor = _resolve_actor(db, group) if group else None
        if actor:
            actor.last_seen = discovered
        public_url = safe_url(str(item.get("url") or ""))
        if source_name == "ransomware.live" and "ransomware.live" not in public_url:
            public_url = PUBLIC_PORTAL
        mention = DarkWebMention(
            external_id=external,
            source_type="ransomware_claim",
            source_name=source_name[:200],
            title=f"Unverified claim: {victim}"[:300],
            url=public_url,
            excerpt=description or "Attacker-claimed victim record from a public disclosure feed. The leak site was not accessed.",
            victim=victim,
            country=country,
            industry=industry,
            actor_name=actor.name if actor else group,
            mention_type="ransomware_claim",
            email_domain=domain if "." in domain else "",
            brand_id=brand_hit.brand.id if brand_hit else None,
            brand_names=[hit.brand.name for hit in hits[:5]],
            discovered_at=discovered,
            verified=False,
            demo=False,
        )
        db.add(mention)
        db.flush()
        if brand_hit:
            record_darkweb_incident(db, mention, brand_hit.brand, severity="high")
        stored += 1
    return {"stored": stored, "skipped": skipped, "received": len(rows) if isinstance(rows, list) else 0}


def collect_darkweb(db: Session) -> dict:
    from app.collectors.sources import collect_enabled_sources

    return collect_enabled_sources(db)


def collect_ransomware_live(db: Session) -> dict:
    payload = fetch_json(RECENT_VICTIMS, max_bytes=8_000_000, limiter=RANSOM_LIMITER)
    return store_claim_rows(db, payload, source_name="ransomware.live")


def ingest_observation(db: Session, payload: dict, *, demo: bool = False) -> DarkWebMention:
    """Analyst-supplied observation from an approved feed. Credential fields are refused upstream."""
    title = redact(payload["title"])[:300]
    excerpt = redact(payload.get("excerpt") or "")[:1500]
    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    email_domain = (payload.get("email_domain") or "").lower().strip()
    hits = match_brands(brands, f"{title}\n{excerpt}\n{email_domain}", threat=True)
    if payload.get("brand"):
        extra = match_brands(brands, payload["brand"], threat=True)
        if extra and extra[0] not in hits:
            hits = extra + hits
    brand = hits[0].brand if hits else None
    if email_domain:
        for candidate in brands:
            if email_domain in [item.lower() for item in (candidate.email_domains or [])]:
                brand = candidate
                break
    discovered = payload.get("discovered_at") or utcnow()
    mention = DarkWebMention(
        external_id=_external_id(payload.get("source_name") or "ingest", title, str(discovered)),
        source_type="ingest",
        source_name=redact(payload.get("source_name") or "analyst-ingest")[:200],
        title=title,
        url=safe_url(payload.get("url") or ""),
        excerpt=excerpt,
        victim="",
        country=canonical_country(payload.get("country")) or "",
        industry=canonical_industry(payload.get("industry")) or (brand.sector if brand else ""),
        actor_name=redact(payload.get("actor_name") or "")[:160],
        mention_type=payload["mention_type"],
        exposure_count=payload.get("exposure_count"),
        email_domain=email_domain[:200],
        brand_id=brand.id if brand else None,
        brand_names=[hit.brand.name for hit in hits[:5]] or ([brand.name] if brand else []),
        discovered_at=discovered,
        verified=False,
        demo=demo,
    )
    db.add(mention)
    db.flush()
    if brand and payload["mention_type"] in {"credential_exposure", "access_sale", "data_leak", "ransomware_claim"}:
        record_darkweb_incident(db, mention, brand, severity="high")
    if mention.actor_name:
        _resolve_actor(db, mention.actor_name)
    return mention

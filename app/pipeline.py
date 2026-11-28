"""Turn a collected document into articles, indicators, mentions, and incidents."""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.extractor import extract_iocs
from app.extractor import is_global_ip
from app.indicators import HASH_TYPES, heuristic_severity, is_exportable
from app.matching import match_brands
from app.models import (
    Article,
    ArticleActor,
    Brand,
    BrandMention,
    CveMention,
    CVE,
    IOC,
    IOCSighting,
    Incident,
    ThreatActor,
)
from app.redact import redact
from app.reference import MALWARE_FAMILIES, actor_names
from app.risk import score_article
from app.tagging import SECTOR_INDUSTRY, TextProfile, analyze, pack, unpack
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


def _clip(value: str, limit: int) -> str:
    return (value or "").strip()[:limit]


def _official_hosts(brands: list[Brand]) -> set[str]:
    hosts = set()
    for brand in brands:
        for domain in brand.official_domains or []:
            hosts.add(domain.lower().removeprefix("www."))
    return hosts


def _actor_catalog(db: Session) -> tuple[list[ThreatActor], list[str]]:
    actors = db.scalars(select(ThreatActor)).all()
    names = []
    for actor in actors:
        names.append(actor.name)
        names.extend(actor.aliases or [])
    if not names:
        names = actor_names()
    return list(actors), names


def _resolve_actors(actors: list[ThreatActor], labels: list[str]) -> list[ThreatActor]:
    wanted = {label.casefold() for label in labels}
    matched = []
    for actor in actors:
        names = [actor.name, *(actor.aliases or [])]
        if any(name.casefold() in wanted for name in names):
            matched.append(actor)
    return matched


def _context(text: str, value: str) -> str:
    index = text.lower().find(value.lower()[:80])
    if index < 0:
        index = 0
    return redact(text[max(0, index - 60) : index + 140])[:300]


def _append_country(existing: str, country: str) -> str:
    values = unpack(existing)
    if country and country not in values:
        values.append(country)
    return pack(values)


def upsert_ioc(
    db: Session,
    *,
    ioc_type: str,
    value: str,
    normalized: str,
    source: str,
    article: Article | None,
    context: str,
    country: str,
    demo: bool,
    actor_name: str = "",
    malware_family: str = "",
) -> IOC:
    row = db.scalar(select(IOC).where(IOC.ioc_type == ioc_type, IOC.normalized == normalized))
    now = utcnow()
    if row is None:
        severity, level = heuristic_severity(ioc_type, normalized)
        row = IOC(
            ioc_type=ioc_type,
            value=value,
            normalized=normalized,
            first_seen=now,
            last_seen=now,
            severity=severity,
            risk_level=level,
            actor_name=actor_name,
            malware_family=malware_family,
            demo=demo,
            countries_text=_append_country("", country),
            exportable=is_exportable(ioc_type, normalized) and not demo,
        )
        db.add(row)
        db.flush()
    else:
        row.last_seen = now
        if not demo:
            row.demo = False
            row.exportable = is_exportable(ioc_type, normalized)
        if actor_name and not row.actor_name:
            row.actor_name = actor_name
        if malware_family and not row.malware_family:
            row.malware_family = malware_family
        row.countries_text = _append_country(row.countries_text, country)
    article_id = article.id if article is not None else None
    sighting = db.scalar(
        select(IOCSighting).where(
            IOCSighting.ioc_id == row.id,
            IOCSighting.article_id == article_id,
            IOCSighting.source == source[:200],
        )
    )
    if sighting is None:
        db.add(
            IOCSighting(
                ioc_id=row.id,
                article_id=article_id,
                source=source[:200],
                seen_at=now,
                context=context,
                country=country,
            )
        )
    return row


def ingest_article(
    db: Session,
    *,
    source: str,
    feed_name: str,
    author: str,
    title: str,
    url: str,
    published_at: datetime,
    content: str,
    summary: str,
    demo: bool = False,
    fetched_at: datetime | None = None,
    date_missing: bool = False,
    guid: str = "",
    url_hash: str = "",
) -> str:
    url = _clip(url, 1000)
    if not url:
        return "skipped"
    title = _clip(title, 500)
    content = _clip(redact(content), 20000)
    summary = _clip(redact(summary or content[:400]), 1200)
    author = _clip(author, 200)
    digest = hashlib.sha256(f"{title}\n{content}".encode("utf-8")).hexdigest()
    existing = db.scalar(select(Article).where(Article.url == url))
    if existing and existing.content_hash == digest:
        return "unchanged"
    created = existing is None
    article = existing
    if article is None:
        article = Article(url=url)
        db.add(article)
    article.source = _clip(source, 200)
    article.feed_name = _clip(feed_name or source, 200)
    article.author = author
    article.title = title
    article.published_at = published_at
    article.collected_at = utcnow()
    article.fetched_at = fetched_at or utcnow()
    article.date_missing = bool(date_missing)
    if guid:
        article.guid = guid[:500]
    if url_hash:
        article.url_hash = url_hash[:64]
    article.content = content
    article.summary = summary
    article.content_hash = digest
    article.demo = demo if created else article.demo and demo
    if not demo:
        article.demo = False
    db.flush()

    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    actors, names = _actor_catalog(db)
    text = f"{title}\n{summary}\n{content}"
    profile = analyze(text, malware=MALWARE_FAMILIES, actors=names)
    hits = match_brands(brands, text, threat=profile.threat)
    industries = list(profile.industries)
    for hit in hits:
        mapped = SECTOR_INDUSTRY.get(hit.brand.sector)
        if mapped and mapped not in industries:
            industries.append(mapped)
    profile = TextProfile(
        countries=profile.countries,
        industries=industries,
        is_mena=profile.is_mena,
        priority=profile.priority or any(item in {"retail", "hospitality", "food", "pharmacy", "fashion", "leisure", "health_beauty"} for item in industries),
        ransomware=profile.ransomware,
        phishing=profile.phishing,
        leak=profile.leak,
        exploited=profile.exploited,
        malware=profile.malware,
        actors=profile.actors,
    )
    article.countries_text = pack(profile.countries)
    article.industries_text = pack(profile.industries)
    article.is_mena = profile.is_mena
    article.priority_sector = profile.priority

    for hit in hits:
        mention = db.scalar(
            select(BrandMention).where(BrandMention.article_id == article.id, BrandMention.brand_id == hit.brand.id)
        )
        if mention is None:
            db.add(
                BrandMention(
                    article_id=article.id,
                    brand_id=hit.brand.id,
                    confidence=hit.confidence,
                    snippet=hit.snippet,
                )
            )
        else:
            mention.confidence = hit.confidence
            mention.snippet = hit.snippet

    linked = _resolve_actors(actors, profile.actors)
    for actor in linked:
        if db.scalar(select(ArticleActor).where(ArticleActor.article_id == article.id, ArticleActor.actor_id == actor.id)) is None:
            db.add(ArticleActor(article_id=article.id, actor_id=actor.id))
        actor.last_seen = utcnow()

    host = (urlsplit(url).hostname or "").lower()
    deny = _official_hosts(brands)
    if host:
        deny.add(host.removeprefix("www."))
    indicators = extract_iocs(text, deny_hosts=deny, malware=MALWARE_FAMILIES, actors=names)
    country = profile.countries[0] if profile.countries else ""
    actor_name = linked[0].name if linked else ""
    malware_name = profile.malware[0] if profile.malware else ""
    critical_ioc = False
    for indicator in indicators:
        if indicator.ioc_type == "cve":
            _ensure_cve(db, indicator.normalized)
            if db.scalar(select(CveMention).where(CveMention.article_id == article.id, CveMention.cve_id == indicator.normalized)) is None:
                db.add(CveMention(article_id=article.id, cve_id=indicator.normalized))
        row = upsert_ioc(
            db,
            ioc_type=indicator.ioc_type,
            value=indicator.value,
            normalized=indicator.normalized,
            source=article.feed_name or source,
            article=article,
            context=_context(text, indicator.value),
            country=country,
            demo=bool(article.demo),
            actor_name=actor_name if indicator.ioc_type == "threat_actor" else "",
            malware_family=malware_name if indicator.ioc_type == "malware_family" else "",
        )
        if row.ioc_type in HASH_TYPES or (row.ioc_type in {"ipv4", "ipv6"} and is_global_ip(row.normalized)):
            critical_ioc = True

    sophistication = max((actor.sophistication for actor in linked), default=0)
    result = score_article(
        ransomware=profile.ransomware,
        leak=profile.leak,
        phishing=profile.phishing,
        exploited=profile.exploited,
        mena=profile.is_mena,
        priority_sector=profile.priority,
        actor_sophistication=sophistication,
        critical_ioc=critical_ioc,
    )
    article.risk_score = result.score
    article.risk_level = result.level
    article.explanation = result.as_dict()["factors"]
    _open_incidents(db, article, hits, linked, profile, result.level)
    try:
        from app.campaigns import note_campaign

        note_campaign(db, article, hits, profile)
    except Exception:
        logger.info("Impersonation campaign tag skipped")
    try:
        from app.appmatch import link_article

        link_article(db, article)
    except Exception:
        logger.info("Application link skipped")
    return "created" if created else "updated"


def _ensure_cve(db: Session, cve_id: str) -> None:
    if db.scalar(select(CVE).where(CVE.cve_id == cve_id)):
        return
    db.add(
        CVE(
            cve_id=cve_id,
            title=cve_id,
            description="Extracted from collected reporting. CVSS and KEV status are filled when NVD or CISA is polled.",
            source="extracted",
            mitigation="Apply the vendor's fixed version and follow the official advisory. This record does not contain exploit instructions.",
        )
    )


def _open_incidents(db: Session, article: Article, hits, linked, profile: TextProfile, level: str) -> None:
    if level not in {"medium", "high", "critical"} and not profile.threat:
        return
    actor_name = linked[0].name if linked else ""
    country = profile.countries[0] if profile.countries else ""
    industry = profile.industries[0] if profile.industries else ""
    strong = [hit for hit in hits if hit.confidence >= 0.7]
    if not strong:
        return
    for hit in strong[:5]:
        key = f"article:{article.id}:brand:{hit.brand.id}"
        if db.scalar(select(Incident).where(Incident.dedup_key == key)):
            continue
        db.add(
            Incident(
                dedup_key=key,
                title=_clip(f"{hit.brand.name}: {article.title}", 300),
                summary=article.summary[:800],
                severity=level if level != "informational" else "low",
                status="open",
                brand_id=hit.brand.id,
                article_id=article.id,
                actor_name=actor_name,
                country=country,
                industry=industry or hit.brand.sector,
                opened_at=article.published_at,
                demo=article.demo,
            )
        )


def record_darkweb_incident(db: Session, mention, brand: Brand | None, severity: str = "high") -> None:
    if brand is None:
        return
    key = f"darkweb:{mention.id}:brand:{brand.id}"
    if db.scalar(select(Incident).where(Incident.dedup_key == key)):
        return
    db.add(
        Incident(
            dedup_key=key,
            title=_clip(f"{brand.name}: {mention.title or mention.mention_type}", 300),
            summary=_clip(
                "Unverified exposure alert. Password material and criminal-site links are not stored. " + (mention.excerpt or ""),
                800,
            ),
            severity=severity,
            status="open",
            brand_id=brand.id,
            actor_name=mention.actor_name or "",
            country=mention.country or "",
            industry=mention.industry or brand.sector,
            opened_at=mention.discovered_at,
            demo=mention.demo,
        )
    )

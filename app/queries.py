"""Read models shared by the API, dashboard, and chatbot."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (
    ActorTechnique,
    Article,
    ArticleActor,
    Brand,
    BrandMention,
    CVE,
    CveMention,
    DarkWebMention,
    Enrichment,
    IOC,
    IOCSighting,
    Impersonation,
    Incident,
    RiskAssessment,
    ThreatActor,
)
from app.tagging import canonical_country, canonical_industry, unpack
from app.timeutil import iso, utcnow


@dataclass
class SearchFilters:
    q: str | None = None
    brand: str | None = None
    country: str | None = None
    source: str | None = None
    industry: str | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    ioc_type: str | None = None
    page: int = 1
    page_size: int = 25


def find_brand(db: Session, text: str | None) -> Brand | None:
    if not text:
        return None
    folded = text.strip().casefold()
    brands = db.scalars(select(Brand)).all()
    for brand in brands:
        if brand.name.casefold() == folded or brand.slug == folded.replace(" ", "-"):
            return brand
    contained = []
    for brand in brands:
        if brand.name.casefold() in folded:
            contained.append(brand)
            continue
        for keyword in brand.keywords or []:
            if keyword.casefold() in folded:
                contained.append(brand)
                break
    if not contained:
        return None
    return max(contained, key=lambda brand: len(brand.name))


def _hide(model, stmt):
    if settings.demo_enabled:
        return stmt
    return stmt.where(model.demo.is_(False))


def _window(stmt, column, filters: SearchFilters):
    if filters.date_from:
        stmt = stmt.where(column >= filters.date_from)
    if filters.date_to:
        stmt = stmt.where(column <= filters.date_to)
    return stmt


def _paginate(db: Session, stmt, filters: SearchFilters):
    page = max(1, filters.page)
    size = min(200, max(1, filters.page_size))
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    rows = db.scalars(stmt.offset((page - 1) * size).limit(size)).all()
    return rows, int(total), page, size


def _brand_map(db: Session, article_ids: list[int]) -> dict[int, list[str]]:
    if not article_ids:
        return {}
    rows = db.execute(
        select(BrandMention.article_id, Brand.name)
        .join(Brand, Brand.id == BrandMention.brand_id)
        .where(BrandMention.article_id.in_(article_ids))
    ).all()
    grouped: dict[int, list[str]] = {}
    for article_id, name in rows:
        grouped.setdefault(article_id, []).append(name)
    return grouped


def article_dict(article: Article, brands: list[str] | None = None) -> dict:
    return {
        "id": article.id,
        "source": article.source,
        "author": article.author,
        "title": article.title,
        "url": article.url,
        "published_at": iso(article.published_at),
        "summary": article.summary,
        "countries": unpack(article.countries_text),
        "industries": unpack(article.industries_text),
        "is_mena": article.is_mena,
        "priority_sector": article.priority_sector,
        "risk_score": article.risk_score,
        "risk_level": article.risk_level,
        "brands": brands or [],
        "demo": article.demo,
    }


def list_articles(db: Session, filters: SearchFilters) -> dict:
    stmt = _hide(Article, select(Article))
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((Article.title.ilike(like)) | (Article.summary.ilike(like)) | (Article.content.ilike(like)))
    if filters.source:
        stmt = stmt.where(Article.source == filters.source)
    country = canonical_country(filters.country)
    if country:
        stmt = stmt.where(Article.countries_text.like(f"%|{country}|%"))
    industry = canonical_industry(filters.industry)
    if industry:
        stmt = stmt.where(Article.industries_text.like(f"%|{industry}|%"))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size}
    if brand:
        stmt = stmt.where(Article.id.in_(select(BrandMention.article_id).where(BrandMention.brand_id == brand.id)))
    stmt = _window(stmt, Article.published_at, filters).order_by(Article.published_at.desc())
    rows, total, page, size = _paginate(db, stmt, filters)
    names = _brand_map(db, [row.id for row in rows])
    return {
        "items": [article_dict(row, names.get(row.id, [])) for row in rows],
        "total": total,
        "page": page,
        "page_size": size,
    }


def get_article(db: Session, article_id: int) -> dict | None:
    article = db.get(Article, article_id)
    if article is None or (article.demo and not settings.demo_enabled):
        return None
    payload = article_dict(article, _brand_map(db, [article.id]).get(article.id, []))
    payload["content"] = article.content
    payload["explanation"] = article.explanation
    payload["iocs"] = [
        ioc_dict(ioc)
        for ioc in db.scalars(
            select(IOC).join(IOCSighting, IOCSighting.ioc_id == IOC.id).where(IOCSighting.article_id == article.id)
        ).all()
    ]
    return payload


def ioc_dict(ioc: IOC) -> dict:
    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "normalized": ioc.normalized,
        "first_seen": iso(ioc.first_seen),
        "last_seen": iso(ioc.last_seen),
        "severity": ioc.severity,
        "risk_level": ioc.risk_level,
        "malware_family": ioc.malware_family,
        "actor_name": ioc.actor_name,
        "countries": unpack(ioc.countries_text),
        "exportable": ioc.exportable,
        "demo": ioc.demo,
        "tags": ioc.tags or [],
    }


def list_iocs(db: Session, filters: SearchFilters) -> dict:
    stmt = _hide(IOC, select(IOC))
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((IOC.value.ilike(like)) | (IOC.normalized.ilike(like)) | (IOC.actor_name.ilike(like)))
    if filters.ioc_type:
        stmt = stmt.where(IOC.ioc_type == filters.ioc_type)
    country = canonical_country(filters.country)
    if country:
        stmt = stmt.where(IOC.countries_text.like(f"%|{country}|%"))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size}
    if brand:
        article_ids = select(BrandMention.article_id).where(BrandMention.brand_id == brand.id)
        stmt = stmt.where(IOC.id.in_(select(IOCSighting.ioc_id).where(IOCSighting.article_id.in_(article_ids))))
    stmt = _window(stmt, IOC.last_seen, filters).order_by(IOC.last_seen.desc())
    rows, total, page, size = _paginate(db, stmt, filters)
    return {"items": [ioc_dict(row) for row in rows], "total": total, "page": page, "page_size": size}


def get_ioc(db: Session, ioc_id: int) -> dict | None:
    ioc = db.get(IOC, ioc_id)
    if ioc is None or (ioc.demo and not settings.demo_enabled):
        return None
    payload = ioc_dict(ioc)
    payload["sightings"] = [
        {
            "source": row.source,
            "seen_at": iso(row.seen_at),
            "country": row.country,
            "context": row.context,
            "article_id": row.article_id,
        }
        for row in db.scalars(select(IOCSighting).where(IOCSighting.ioc_id == ioc.id).order_by(IOCSighting.seen_at.desc())).all()
    ]
    payload["enrichment"] = [
        {"provider": row.provider, "fetched_at": iso(row.fetched_at), "payload": row.payload}
        for row in db.scalars(select(Enrichment).where(Enrichment.ioc_id == ioc.id)).all()
    ]
    return payload


def cve_dict(row: CVE) -> dict:
    return {
        "cve_id": row.cve_id,
        "title": row.title,
        "description": row.description,
        "cvss": row.cvss,
        "severity": row.severity,
        "vendors": row.vendors or [],
        "products": row.products or [],
        "industries": row.industries or [],
        "kev": row.kev,
        "ransomware_use": row.ransomware_use,
        "exploited": row.exploited,
        "watched": row.watched,
        "published": iso(row.published),
        "references": row.references or [],
        "mitigation": row.mitigation,
        "source": row.source,
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "explanation": row.explanation or [],
    }


def list_cves(db: Session, filters: SearchFilters, *, critical_only: bool = False) -> dict:
    stmt = select(CVE)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((CVE.cve_id.ilike(like)) | (CVE.title.ilike(like)) | (CVE.description.ilike(like)))
    if critical_only:
        stmt = stmt.where((CVE.cvss >= 8) | (CVE.kev.is_(True)) | (CVE.risk_level.in_(["high", "critical"])))
    industry = canonical_industry(filters.industry)
    stmt = stmt.order_by(CVE.kev.desc(), CVE.cvss.desc(), CVE.cve_id.asc())
    if not industry:
        rows, total, page, size = _paginate(db, stmt, filters)
        return {"items": [cve_dict(row) for row in rows], "total": total, "page": page, "page_size": size}
    mentioned = set(
        db.scalars(
            select(CveMention.cve_id)
            .join(Article, Article.id == CveMention.article_id)
            .where(Article.industries_text.like(f"%|{industry}|%"))
        ).all()
    )
    matched = [row for row in db.scalars(stmt).all() if industry in (row.industries or []) or row.cve_id in mentioned]
    page = max(1, filters.page)
    size = min(200, max(1, filters.page_size))
    start = (page - 1) * size
    return {
        "items": [cve_dict(row) for row in matched[start : start + size]],
        "total": len(matched),
        "page": page,
        "page_size": size,
    }


def list_incidents(db: Session, filters: SearchFilters) -> dict:
    stmt = _hide(Incident, select(Incident))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size}
    if brand:
        stmt = stmt.where(Incident.brand_id == brand.id)
    country = canonical_country(filters.country)
    if country:
        stmt = stmt.where(Incident.country == country)
    industry = canonical_industry(filters.industry)
    if industry:
        stmt = stmt.where(Incident.industry == industry)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((Incident.title.ilike(like)) | (Incident.summary.ilike(like)))
    stmt = _window(stmt, Incident.opened_at, filters).order_by(Incident.opened_at.desc())
    rows, total, page, size = _paginate(db, stmt, filters)
    return {
        "items": [
            {
                "id": row.id,
                "title": row.title,
                "summary": row.summary,
                "severity": row.severity,
                "status": row.status,
                "actor_name": row.actor_name,
                "country": row.country,
                "industry": row.industry,
                "opened_at": iso(row.opened_at),
                "brand_id": row.brand_id,
                "demo": row.demo,
            }
            for row in rows
        ],
        "total": total,
        "page": page,
        "page_size": size,
    }


def darkweb_dict(row: DarkWebMention) -> dict:
    return {
        "id": row.id,
        "source_type": row.source_type,
        "source_name": row.source_name,
        "title": row.title,
        "url": row.url,
        "excerpt": row.excerpt,
        "victim": row.victim,
        "country": row.country,
        "industry": row.industry,
        "actor_name": row.actor_name,
        "mention_type": row.mention_type,
        "exposure_count": row.exposure_count,
        "email_domain": row.email_domain,
        "brand_names": row.brand_names or [],
        "discovered_at": iso(row.discovered_at),
        "verified": row.verified,
        "demo": row.demo,
        "disclaimer": "Attacker claims are unverified. Passwords and criminal-site links are not stored.",
    }


def list_darkweb(db: Session, filters: SearchFilters) -> dict:
    stmt = _hide(DarkWebMention, select(DarkWebMention))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size}
    if brand:
        stmt = stmt.where(DarkWebMention.brand_id == brand.id)
    country = canonical_country(filters.country)
    if country:
        stmt = stmt.where(DarkWebMention.country == country)
    industry = canonical_industry(filters.industry)
    if industry:
        stmt = stmt.where(DarkWebMention.industry == industry)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((DarkWebMention.title.ilike(like)) | (DarkWebMention.excerpt.ilike(like)) | (DarkWebMention.victim.ilike(like)))
    stmt = _window(stmt, DarkWebMention.discovered_at, filters).order_by(DarkWebMention.discovered_at.desc())
    rows, total, page, size = _paginate(db, stmt, filters)
    return {"items": [darkweb_dict(row) for row in rows], "total": total, "page": page, "page_size": size}


def list_phishing(db: Session, filters: SearchFilters) -> dict:
    stmt = _hide(Impersonation, select(Impersonation))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size}
    if brand:
        stmt = stmt.where(Impersonation.brand_id == brand.id)
    if filters.q:
        stmt = stmt.where(Impersonation.value.ilike(f"%{filters.q.strip()}%"))
    stmt = _window(stmt, Impersonation.last_seen, filters).order_by(Impersonation.confidence.desc())
    rows, total, page, size = _paginate(db, stmt, filters)
    names = {brand.id: brand.name for brand in db.scalars(select(Brand)).all()}
    return {
        "items": [
            {
                "id": row.id,
                "kind": row.kind,
                "value": row.value,
                "brand": names.get(row.brand_id, ""),
                "classification": row.classification,
                "confidence": row.confidence,
                "reason": row.reason,
                "resolves": row.resolves,
                "first_seen": iso(row.first_seen),
                "last_seen": iso(row.last_seen),
                "demo": row.demo,
            }
            for row in rows
        ],
        "total": total,
        "page": page,
        "page_size": size,
    }


def list_actors(db: Session, filters: SearchFilters) -> dict:
    stmt = select(ThreatActor)
    industry = canonical_industry(filters.industry)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((ThreatActor.name.ilike(like)) | (ThreatActor.description.ilike(like)))
    rows = db.scalars(stmt.order_by(ThreatActor.name)).all()
    if industry:
        rows = [row for row in rows if industry in (row.industries or [])]
    start = (max(filters.page, 1) - 1) * filters.page_size
    page_rows = rows[start : start + filters.page_size]
    return {
        "items": [_actor_dict(db, row) for row in page_rows],
        "total": len(rows),
        "page": max(filters.page, 1),
        "page_size": filters.page_size,
    }


def _actor_dict(db: Session, actor: ThreatActor) -> dict:
    techniques = db.scalars(select(ActorTechnique).where(ActorTechnique.actor_id == actor.id)).all()
    return {
        "id": actor.id,
        "name": actor.name,
        "aliases": actor.aliases or [],
        "sophistication": actor.sophistication,
        "description": actor.description,
        "motivations": actor.motivations,
        "countries": actor.countries or [],
        "industries": actor.industries or [],
        "malware": actor.malware or [],
        "last_seen": iso(actor.last_seen),
        "techniques": [
            {"technique_id": row.technique_id, "tactic": row.tactic, "name": row.name} for row in techniques
        ],
    }


def get_actor(db: Session, actor_id: int) -> dict | None:
    actor = db.get(ThreatActor, actor_id)
    if actor is None:
        return None
    payload = _actor_dict(db, actor)
    payload["incidents"] = list_incidents(db, SearchFilters(q=actor.name, page_size=20))["items"]
    return payload


def brand_dict(brand: Brand, risk: RiskAssessment | None = None) -> dict:
    return {
        "id": brand.id,
        "name": brand.name,
        "slug": brand.slug,
        "sector": brand.sector,
        "official_domains": brand.official_domains or [],
        "keywords": brand.keywords or [],
        "email_domains": brand.email_domains or [],
        "case_sensitive": brand.case_sensitive,
        "active": brand.active,
        "discovered": brand.discovered,
        "notes": brand.notes,
        "risk_score": risk.score if risk else 0,
        "risk_level": risk.level if risk else "informational",
        "explanation": risk.explanation if risk else [],
        "calculated_at": iso(risk.calculated_at) if risk else None,
    }


def list_brands(db: Session, filters: SearchFilters) -> dict:
    stmt = select(Brand).where(Brand.active.is_(True))
    if filters.q:
        stmt = stmt.where(Brand.name.ilike(f"%{filters.q.strip()}%"))
    industry = canonical_industry(filters.industry)
    if industry:
        stmt = stmt.where(Brand.sector == industry)
    stmt = stmt.order_by(Brand.name)
    rows, total, page, size = _paginate(db, stmt, filters)
    risks = {
        row.subject_key: row
        for row in db.scalars(select(RiskAssessment).where(RiskAssessment.subject_type == "brand")).all()
    }
    return {
        "items": [brand_dict(row, risks.get(row.slug)) for row in rows],
        "total": total,
        "page": page,
        "page_size": size,
    }


def _month_key(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.strftime("%Y-%m")


def _day_key(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.strftime("%Y-%m-%d")


def dashboard(db: Session, filters: SearchFilters) -> dict:
    from app.cache import cache

    cache_key = "dash:" + repr(filters)
    cached = cache.get_json(cache_key)
    if cached and not filters.q:
        return cached
    articles = list_articles(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    incidents = list_incidents(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    iocs = list_iocs(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    cves = list_cves(db, SearchFilters(page=1, page_size=1, industry=filters.industry), critical_only=True)
    darkweb = list_darkweb(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    phishing = list_phishing(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200}))
    brands = list_brands(db, SearchFilters(industry=filters.industry, q=filters.brand, page=1, page_size=200))
    brand_risk = sorted(brands["items"], key=lambda item: item["risk_score"], reverse=True)[:12]
    actor_rows = db.execute(
        select(Incident.actor_name, func.count(Incident.id))
        .where(Incident.actor_name != "")
        .group_by(Incident.actor_name)
        .order_by(func.count(Incident.id).desc())
        .limit(10)
    ).all()
    if not settings.demo_enabled:
        actor_rows = db.execute(
            select(Incident.actor_name, func.count(Incident.id))
            .where(Incident.actor_name != "", Incident.demo.is_(False))
            .group_by(Incident.actor_name)
            .order_by(func.count(Incident.id).desc())
            .limit(10)
        ).all()
    geo: dict[str, int] = {}
    for row in db.scalars(_hide(Article, select(Article))).all():
        if filters.brand or filters.country or filters.industry or filters.date_from:
            break
        for country in unpack(row.countries_text):
            geo[country] = geo.get(country, 0) + 1
    if not geo:
        for item in list_articles(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200}))["items"]:
            for country in item["countries"]:
                geo[country] = geo.get(country, 0) + 1
    since = utcnow() - timedelta(days=30)
    sighting_stmt = select(IOCSighting).where(IOCSighting.seen_at >= since)
    if not settings.demo_enabled:
        sighting_stmt = sighting_stmt.join(IOC, IOC.id == IOCSighting.ioc_id).where(IOC.demo.is_(False))
    sightings = db.scalars(sighting_stmt).all()
    trend: dict[str, int] = {}
    for sighting in sightings:
        key = _day_key(sighting.seen_at)
        trend[key] = trend.get(key, 0) + 1
    monthly: dict[str, int] = {}
    for item in list_articles(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200}))["items"]:
        published = item["published_at"]
        if published:
            monthly[published[:7]] = monthly.get(published[:7], 0) + 1
    phishing_counts = {"legitimate": 0, "suspicious": 0, "malicious": 0}
    for item in phishing["items"]:
        phishing_counts[item["classification"]] = phishing_counts.get(item["classification"], 0) + 1
    payload = {
        "demo_data": settings.demo_enabled,
        "total_articles": articles["total"],
        "total_incidents": incidents["total"],
        "total_iocs": iocs["total"],
        "critical_cves": cves["total"],
        "darkweb_mentions": darkweb["total"],
        "brand_risk": brand_risk,
        "threat_actors": [{"name": name, "incidents": count} for name, count in actor_rows if name],
        "geographic": [{"country": key, "count": value} for key, value in sorted(geo.items(), key=lambda item: item[1], reverse=True)],
        "phishing": phishing_counts,
        "ioc_trend": [{"day": key, "count": trend[key]} for key in sorted(trend)],
        "monthly_trends": [{"month": key, "count": monthly[key]} for key in sorted(monthly)],
    }
    cache.set_json(cache_key, payload, 60)
    return payload

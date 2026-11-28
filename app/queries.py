"""Read models shared by the API, dashboard, and chatbot."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import String, cast, func, select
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
    severity: str | None = None
    application: str | None = None
    kev_only: bool = False
    date_from: datetime | None = None
    date_to: datetime | None = None
    ioc_type: str | None = None
    tier: str | None = None
    category: str | None = None
    vendor: str | None = None
    min_confidence: float | None = None
    status: str | None = None
    sort: str | None = None
    window: str | None = None
    cve_view: str | None = None
    product: str | None = None
    include_older: bool = False
    include_low: bool = False
    min_epss: float | None = None
    since: datetime | None = None
    page: int = 1
    page_size: int = 25

    def active(self) -> dict:
        shown = {}
        for key, value in self.__dict__.items():
            if key in {"page", "page_size", "sort"} or value in (None, "", False):
                continue
            shown[key] = value.isoformat() if isinstance(value, datetime) else value
        return shown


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


def _empty(filters: SearchFilters) -> dict:
    return {"items": [], "total": 0, "page": 1, "page_size": filters.page_size, "active_filters": filters.active()}


def _known_country(filters: SearchFilters) -> tuple[str | None, bool]:
    """Return the canonical country, and whether the filter must match nothing."""
    if not filters.country:
        return None, False
    name = canonical_country(filters.country)
    if name is None:
        return None, True
    return name, False


def _known_industry(filters: SearchFilters) -> tuple[str | None, bool]:
    if not filters.industry:
        return None, False
    name = canonical_industry(filters.industry)
    if name is None:
        return None, True
    return name, False


def _application_ids(db: Session, filters: SearchFilters):
    if not filters.application:
        return None, False
    from app.inventory import find_application

    app = find_application(db, filters.application)
    if app is None:
        return None, True
    return app, False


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
        "fetched_at": iso(getattr(article, "fetched_at", None) or article.collected_at),
        "date_missing": bool(getattr(article, "date_missing", False)),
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
    country, country_miss = _known_country(filters)
    industry, industry_miss = _known_industry(filters)
    app, app_miss = _application_ids(db, filters)
    if country_miss or industry_miss or app_miss:
        return _empty(filters)
    stmt = _hide(Article, select(Article))
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((Article.title.ilike(like)) | (Article.summary.ilike(like)) | (Article.content.ilike(like)))
    if filters.source:
        stmt = stmt.where(func.lower(Article.source) == filters.source.strip().lower())
    if country:
        stmt = stmt.where(Article.countries_text.like(f"%|{country}|%"))
    if industry:
        stmt = stmt.where(Article.industries_text.like(f"%|{industry}|%"))
    if filters.severity:
        stmt = stmt.where(func.lower(Article.risk_level) == filters.severity.strip().lower())
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return _empty(filters)
    if brand:
        stmt = stmt.where(Article.id.in_(select(BrandMention.article_id).where(BrandMention.brand_id == brand.id)))
    if filters.kev_only:
        kev_articles = select(CveMention.article_id).join(CVE, CVE.cve_id == CveMention.cve_id).where(CVE.kev.is_(True))
        stmt = stmt.where(Article.id.in_(kev_articles))
    if app is not None:
        from app.models import ApplicationArticle

        stmt = stmt.where(Article.id.in_(select(ApplicationArticle.article_id).where(ApplicationArticle.application_id == app.id)))
    order = Article.risk_score.desc() if filters.sort == "risk" else Article.published_at.desc()
    stmt = _fresh(stmt, Article.published_at, filters, "7d").order_by(order)
    rows, total, page, size = _paginate(db, stmt, filters)
    names = _brand_map(db, [row.id for row in rows])
    fresh_count = 0
    if filters.since:
        fresh_count = db.scalar(select(func.count()).select_from(Article).where(Article.collected_at >= filters.since)) or 0
    return {
        "items": [article_dict(row, names.get(row.id, [])) for row in rows],
        "total": total,
        "page": page,
        "page_size": size,
        "new_since": int(fresh_count),
        "window": filters.window or "7d",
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
    country, country_miss = _known_country(filters)
    app, app_miss = _application_ids(db, filters)
    if country_miss or app_miss or (_known_industry(filters)[1]):
        return _empty(filters)
    stmt = _hide(IOC, select(IOC))
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((IOC.value.ilike(like)) | (IOC.normalized.ilike(like)) | (IOC.actor_name.ilike(like)))
    if filters.ioc_type:
        stmt = stmt.where(IOC.ioc_type == filters.ioc_type)
    if filters.source:
        stmt = stmt.where(IOC.id.in_(select(IOCSighting.ioc_id).where(func.lower(IOCSighting.source) == filters.source.strip().lower())))
    if country:
        stmt = stmt.where(IOC.countries_text.like(f"%|{country}|%"))
    if filters.severity:
        stmt = stmt.where(func.lower(IOC.risk_level) == filters.severity.strip().lower())
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return _empty(filters)
    if brand:
        article_ids = select(BrandMention.article_id).where(BrandMention.brand_id == brand.id)
        stmt = stmt.where(IOC.id.in_(select(IOCSighting.ioc_id).where(IOCSighting.article_id.in_(article_ids))))
    if filters.kev_only:
        kev_articles = select(CveMention.article_id).join(CVE, CVE.cve_id == CveMention.cve_id).where(CVE.kev.is_(True))
        stmt = stmt.where(IOC.id.in_(select(IOCSighting.ioc_id).where(IOCSighting.article_id.in_(kev_articles))))
    if app is not None:
        from app.models import ApplicationIoc

        stmt = stmt.where(IOC.id.in_(select(ApplicationIoc.ioc_id).where(ApplicationIoc.application_id == app.id)))
    order = IOC.severity.desc() if filters.sort == "risk" else IOC.last_seen.desc()
    stmt = _window(stmt, IOC.last_seen, filters).order_by(order)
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


def shown_cvss(score: float | None, severity: str | None, version: str | None = "") -> float | None:
    """A missing score is N/A. Zero is a real score only when NVD sent a version or a severity other than N/A."""
    if score is None:
        return None
    if (severity or "") in {"", "N/A"} and not (version or "") and float(score) == 0:
        return None
    if (severity or "") == "N/A" and float(score) == 0:
        return None
    return float(score)


def shown_severity(score: float | None, severity: str | None) -> str:
    if shown_cvss(score, severity) is None and (severity or "") in {"", "N/A"}:
        return "N/A"
    return severity or "N/A"


def _fresh(stmt, column, filters: SearchFilters, default: str):
    from app.freshness import window_start

    if filters.include_older:
        return _window(stmt, column, filters)
    if filters.date_from or filters.date_to:
        return _window(stmt, column, filters)
    start = window_start(filters.window, default)
    if start is None:
        return stmt
    return stmt.where(column >= start)


def cve_dict(row: CVE) -> dict:
    score = shown_cvss(row.cvss, row.severity, getattr(row, "cvss_version", ""))
    return {
        "cve_id": row.cve_id,
        "title": row.title,
        "description": row.description,
        "cvss": score,
        "cvss_display": "N/A" if score is None else score,
        "severity": shown_severity(row.cvss, row.severity),
        "vendors": row.vendors or [],
        "products": row.products or [],
        "industries": row.industries or [],
        "kev": row.kev,
        "ransomware_use": row.ransomware_use,
        "exploited": row.exploited,
        "watched": row.watched,
        "published": iso(row.published),
        "last_modified": iso(getattr(row, "last_modified", None)),
        "fetched_at": iso(getattr(row, "fetched_at", None)),
        "kev_date_added": iso(getattr(row, "kev_date_added", None)),
        "epss": getattr(row, "epss", None),
        "cvss_version": getattr(row, "cvss_version", "") or "",
        "references": row.references or [],
        "mitigation": row.mitigation,
        "source": row.source,
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "explanation": row.explanation or [],
    }


def list_cves(db: Session, filters: SearchFilters, *, critical_only: bool = False) -> dict:
    country_miss = _known_country(filters)[1]
    industry, industry_miss = _known_industry(filters)
    app, app_miss = _application_ids(db, filters)
    if country_miss or industry_miss or app_miss or (filters.brand and find_brand(db, filters.brand) is None):
        return _empty(filters)
    stmt = select(CVE)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((CVE.cve_id.ilike(like)) | (CVE.title.ilike(like)) | (CVE.description.ilike(like)))
    if critical_only:
        stmt = stmt.where((CVE.cvss >= 8) | (CVE.kev.is_(True)) | (CVE.risk_level.in_(["high", "critical"])))
    if filters.kev_only:
        stmt = stmt.where(CVE.kev.is_(True))
    if filters.severity:
        stmt = stmt.where(func.lower(CVE.severity) == filters.severity.strip().lower())
    if filters.vendor:
        stmt = stmt.where(cast(CVE.vendors, String).ilike(f"%{filters.vendor.strip()}%"))
    if filters.product:
        stmt = stmt.where(cast(CVE.products, String).ilike(f"%{filters.product.strip()}%"))
    if filters.min_epss is not None:
        stmt = stmt.where(CVE.epss >= filters.min_epss)
    if not filters.include_older and not filters.date_from and not filters.date_to:
        from app.freshness import window_start

        start = window_start(filters.window, "30d")
        view = (filters.cve_view or "").lower()
        if start is not None:
            if view in {"published", "new", "newly"}:
                stmt = stmt.where(CVE.published >= start)
            elif view in {"updated", "modified"}:
                stmt = stmt.where(CVE.last_modified >= start)
            else:
                stmt = stmt.where((CVE.published >= start) | (CVE.last_modified >= start) | (CVE.kev_date_added >= start))
    else:
        stmt = _window(stmt, CVE.last_modified, filters)
    if filters.brand:
        brand = find_brand(db, filters.brand)
        mentioned = (
            select(CveMention.cve_id)
            .join(Article, Article.id == CveMention.article_id)
            .join(BrandMention, BrandMention.article_id == Article.id)
            .where(BrandMention.brand_id == brand.id)
        )
        stmt = stmt.where(CVE.cve_id.in_(mentioned))
    if app is not None:
        from app.models import ApplicationCve

        linked = select(ApplicationCve.cve_id).where(ApplicationCve.application_id == app.id)
        if filters.min_confidence is not None:
            linked = linked.where(ApplicationCve.confidence >= filters.min_confidence)
        stmt = stmt.where(CVE.cve_id.in_(linked))
    stmt = stmt.order_by(CVE.last_modified.desc(), CVE.kev_date_added.desc(), CVE.published.desc(), CVE.cve_id.asc())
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
    country, country_miss = _known_country(filters)
    industry, industry_miss = _known_industry(filters)
    if country_miss or industry_miss:
        return _empty(filters)
    stmt = _hide(Incident, select(Incident))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return _empty(filters)
    if brand:
        stmt = stmt.where(Incident.brand_id == brand.id)
    if country:
        stmt = stmt.where(Incident.country == country)
    if industry:
        stmt = stmt.where(Incident.industry == industry)
    if filters.severity:
        stmt = stmt.where(func.lower(Incident.severity) == filters.severity.strip().lower())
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
    country, country_miss = _known_country(filters)
    industry, industry_miss = _known_industry(filters)
    if country_miss or industry_miss:
        return _empty(filters)
    stmt = _hide(DarkWebMention, select(DarkWebMention))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return _empty(filters)
    if brand:
        stmt = stmt.where(DarkWebMention.brand_id == brand.id)
    if country:
        stmt = stmt.where(DarkWebMention.country == country)
    if industry:
        stmt = stmt.where(DarkWebMention.industry == industry)
    if filters.source:
        stmt = stmt.where(func.lower(DarkWebMention.source_name) == filters.source.strip().lower())
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((DarkWebMention.title.ilike(like)) | (DarkWebMention.excerpt.ilike(like)) | (DarkWebMention.victim.ilike(like)))
    stmt = _window(stmt, DarkWebMention.discovered_at, filters).order_by(DarkWebMention.discovered_at.desc())
    stmt = _fresh(stmt, DarkWebMention.discovered_at, filters, "all")
    rows, total, page, size = _paginate(db, stmt, filters)
    body = {"items": [darkweb_dict(row) for row in rows], "total": total, "page": page, "page_size": size, "active_filters": filters.active()}
    return _darkweb_guidance(db, body)


def _darkweb_guidance(db: Session, body: dict) -> dict:
    from app.models import IntelSource

    enabled = db.scalar(select(func.count()).select_from(IntelSource).where(IntelSource.enabled.is_(True))) or 0
    body["sources_enabled"] = int(enabled)
    if body.get("total"):
        body["empty_reason"] = ""
    elif not enabled:
        body["empty_reason"] = (
            "No disclosure source is enabled, so the collector has nothing to fetch. "
            "An administrator can enable a public clearnet source (ransomware.live, a CERT feed, or another listed tracker) on this page. "
            "Tor sources stay disabled until an administrator confirms the checks in docs/DARKWEB_AND_TOR.md."
        )
    else:
        named = ", ".join(f"{key}={value}" for key, value in (body.get("active_filters") or {}).items())
        body["empty_reason"] = "Enabled sources have not produced a claim that matches the active filters" + (f" ({named})" if named else "") + "."
    return body


def list_phishing(db: Session, filters: SearchFilters) -> dict:
    country, country_miss = _known_country(filters)
    if country_miss or _known_industry(filters)[1]:
        return _empty(filters)
    stmt = _hide(Impersonation, select(Impersonation))
    brand = find_brand(db, filters.brand)
    if filters.brand and brand is None:
        return _empty(filters)
    if brand:
        stmt = stmt.where(Impersonation.brand_id == brand.id)
    if country:
        stmt = stmt.where(Impersonation.country == country)
    if filters.status:
        stmt = stmt.where(Impersonation.classification == filters.status.strip().lower())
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
                "country": row.country or "",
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
    industry, industry_miss = _known_industry(filters)
    country, country_miss = _known_country(filters)
    if industry_miss or country_miss:
        return _empty(filters)
    stmt = select(ThreatActor)
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((ThreatActor.name.ilike(like)) | (ThreatActor.description.ilike(like)))
    rows = db.scalars(stmt.order_by(ThreatActor.name)).all()
    if industry:
        rows = [row for row in rows if industry in (row.industries or [])]
    if country:
        rows = [row for row in rows if country in (row.countries or [])]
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
    industry, industry_miss = _known_industry(filters)
    if industry_miss or _known_country(filters)[1]:
        return _empty(filters)
    stmt = select(Brand).where(Brand.active.is_(True))
    if filters.brand and not filters.q:
        filters = SearchFilters(**{**filters.__dict__, "q": filters.brand})
    if filters.q:
        stmt = stmt.where(Brand.name.ilike(f"%{filters.q.strip()}%"))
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
    from app.models import Application, ApplicationCve
    from app.ops_status import collection_health
    from app.tagging import MENA_COUNTRIES

    cache_key = "dash:v2:" + repr(filters)
    cached = cache.get_json(cache_key)
    if cached:
        return cached
    narrowed = SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200})
    article_page = list_articles(db, narrowed)
    articles = list_articles(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    incidents = list_incidents(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200}))
    iocs = list_iocs(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    cves = list_cves(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 8}), critical_only=True)
    kev = list_cves(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1, "kev_only": True}))
    darkweb = list_darkweb(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 1}))
    phishing = list_phishing(db, SearchFilters(**{**filters.__dict__, "page": 1, "page_size": 200}))
    if filters.active():
        scores: dict[str, dict] = {}
        for item in article_page["items"]:
            for name in item["brands"]:
                current = scores.get(name)
                if current is None or item["risk_score"] > current["risk_score"]:
                    scores[name] = {"name": name, "risk_score": item["risk_score"], "risk_level": item["risk_level"], "sector": ""}
        brand_risk = sorted(scores.values(), key=lambda item: item["risk_score"], reverse=True)[:12]
    else:
        brands = list_brands(db, SearchFilters(industry=filters.industry, q=filters.brand, page=1, page_size=200))
        brand_risk = sorted(brands["items"], key=lambda item: item["risk_score"], reverse=True)[:12]
    actor_counts: dict[str, int] = {}
    for item in incidents["items"]:
        if item.get("actor_name"):
            actor_counts[item["actor_name"]] = actor_counts.get(item["actor_name"], 0) + 1
    geo: dict[str, int] = {}
    monthly: dict[str, int] = {}
    risk_trend = []
    for item in article_page["items"]:
        for country in item["countries"]:
            geo[country] = geo.get(country, 0) + 1
        published = item["published_at"] or ""
        if published:
            monthly[published[:7]] = monthly.get(published[:7], 0) + 1
            for name in item["brands"]:
                risk_trend.append({"kind": "brand", "name": name, "day": published[:10], "score": item["risk_score"]})
    app_stmt = select(Application).where(Application.active.is_(True), Application.tier == "monitored")
    if filters.application:
        app_row, missing = _application_ids(db, filters)
        app_stmt = app_stmt.where(Application.id == -1 if missing or app_row is None else app_row.id)
    applications = db.scalars(app_stmt.order_by(Application.risk_score.desc(), Application.total_endpoints.desc()).limit(12)).all()
    for app in applications:
        risk_trend.append({"kind": "application", "name": app.name, "day": _day_key(app.updated_at), "score": app.risk_score, "endpoints": app.total_endpoints})
    app_cves = []
    week = utcnow() - timedelta(days=7)
    cve_stmt = (
        select(Application, ApplicationCve, CVE)
        .join(ApplicationCve, ApplicationCve.application_id == Application.id)
        .join(CVE, CVE.cve_id == ApplicationCve.cve_id)
        .where(
            Application.tier == "monitored",
            Application.active.is_(True),
            CVE.cvss >= 9,
            CVE.severity.notin_(["", "N/A"]),
            (CVE.last_modified >= week) | (CVE.published >= week) | (CVE.kev_date_added >= week),
        )
        .order_by(CVE.last_modified.desc(), CVE.published.desc())
    )
    if filters.application:
        app_row, missing = _application_ids(db, filters)
        if missing or app_row is None:
            cve_stmt = cve_stmt.where(Application.id == -1)
        else:
            cve_stmt = cve_stmt.where(Application.id == app_row.id)
    if filters.kev_only:
        cve_stmt = cve_stmt.where(ApplicationCve.is_kev.is_(True))
    cve_stmt = _window(cve_stmt, ApplicationCve.first_seen, filters)
    for app, link, cve in db.execute(cve_stmt.limit(12)).all():
        score = shown_cvss(cve.cvss, cve.severity, cve.cvss_version)
        app_cves.append(
            {
                "cve_id": link.cve_id,
                "application": app.name,
                "endpoints": app.total_endpoints,
                "cvss": "N/A" if score is None else score,
                "severity": shown_severity(cve.cvss, cve.severity),
                "kev": bool(cve.kev),
                "published": iso(cve.published),
                "last_modified": iso(cve.last_modified),
                "kev_date_added": iso(cve.kev_date_added),
                "confidence": link.confidence_band or link.confidence,
                "version_unverified": link.version_unverified,
                "affected": link.affected,
            }
        )
    trend: dict[str, int] = {}
    sighting_stmt = select(IOCSighting)
    if not settings.demo_enabled:
        sighting_stmt = sighting_stmt.join(IOC, IOC.id == IOCSighting.ioc_id).where(IOC.demo.is_(False))
    article_ids = [item["id"] for item in article_page["items"]]
    if filters.active():
        if article_ids:
            sighting_stmt = sighting_stmt.where(IOCSighting.article_id.in_(article_ids))
        else:
            sighting_stmt = sighting_stmt.where(IOCSighting.id == -1)
    else:
        sighting_stmt = sighting_stmt.where(IOCSighting.seen_at >= utcnow() - timedelta(days=30))
    for sighting in db.scalars(sighting_stmt).all():
        key = _day_key(sighting.seen_at)
        trend[key] = trend.get(key, 0) + 1
    ransom_stmt = _hide(DarkWebMention, select(DarkWebMention)).where(DarkWebMention.mention_type == "ransomware_claim")
    country, country_miss = _known_country(filters)
    if country_miss:
        ransom_stmt = ransom_stmt.where(DarkWebMention.id == -1)
    elif country:
        ransom_stmt = ransom_stmt.where(DarkWebMention.country == country)
    else:
        ransom_stmt = ransom_stmt.where(DarkWebMention.country.in_(MENA_COUNTRIES))
    industry, industry_miss = _known_industry(filters)
    if industry_miss:
        ransom_stmt = ransom_stmt.where(DarkWebMention.id == -1)
    elif industry:
        ransom_stmt = ransom_stmt.where(DarkWebMention.industry == industry)
    if filters.brand:
        brand = find_brand(db, filters.brand)
        ransom_stmt = ransom_stmt.where(DarkWebMention.brand_id == (brand.id if brand else -1))
    ransom_stmt = _window(ransom_stmt, DarkWebMention.discovered_at, filters)
    ransomware_mena = len(db.scalars(ransom_stmt).all())
    lookalikes: dict[str, int] = {}
    for item in phishing["items"]:
        if item["classification"] == "legitimate":
            continue
        label = item.get("brand") or "Unassigned"
        lookalikes[label] = lookalikes.get(label, 0) + 1
    phishing_counts = {"legitimate": 0, "suspicious": 0, "malicious": 0}
    for item in phishing["items"]:
        phishing_counts[item["classification"]] = phishing_counts.get(item["classification"], 0) + 1
    days = sorted({point["day"] for point in risk_trend if point.get("day")})
    payload = {
        "demo_data": settings.demo_enabled,
        "generated_at": iso(utcnow()),
        "active_filters": filters.active(),
        "total_articles": articles["total"],
        "total_incidents": incidents["total"],
        "total_iocs": iocs["total"],
        "critical_cves": cves["total"],
        "darkweb_mentions": darkweb["total"],
        "kev_count": kev["total"],
        "ransomware_mena": ransomware_mena,
        "brand_risk": brand_risk,
        "risk_trend": risk_trend,
        "trend_mode": "bar" if len(days) < 2 else "line",
        "new_critical_cves": cves["items"],
        "application_critical_cves": app_cves,
        "threat_actors": [{"name": name, "incidents": count} for name, count in sorted(actor_counts.items(), key=lambda item: item[1], reverse=True)[:10]],
        "geographic": [{"country": key, "count": value} for key, value in sorted(geo.items(), key=lambda item: item[1], reverse=True)],
        "phishing": phishing_counts,
        "lookalikes_by_brand": [{"brand": key, "count": value} for key, value in sorted(lookalikes.items(), key=lambda item: item[1], reverse=True)],
        "latest_articles": article_page["items"][:8],
        "collection_health": collection_health(db),
        "ioc_trend": [{"day": key, "count": trend[key]} for key in sorted(trend)],
        "monthly_trends": [{"month": key, "count": monthly[key]} for key in sorted(monthly)],
    }
    cache.set_json(cache_key, payload, 60)
    return payload

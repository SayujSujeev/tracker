"""Intelligence collections: articles, indicators, CVEs, brands, actors, exposure alerts."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.brands import slugify
from app.collectors.darkweb import ingest_observation
from app.database import get_db
from app.models import Brand, Feed
from app.queries import (
    SearchFilters,
    get_actor,
    get_article,
    get_ioc,
    list_actors,
    list_articles,
    list_brands,
    list_cves,
    list_darkweb,
    list_iocs,
    list_phishing,
    brand_dict,
)
from app.routes.deps import OPERATORS, READ_ROLES, audit, client_ip, require
from app.scoring import refresh_brand_risks
from app.security import Principal
from app.timeutil import iso, parse_iso

router = APIRouter(prefix="/api/v1", tags=["intelligence"])


class BrandIn(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    sector: str = Field(default="retail", max_length=40)
    official_domains: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    email_domains: list[str] = Field(default_factory=list)
    case_sensitive: bool = False
    notes: str = ""


class BrandPatch(BaseModel):
    sector: str | None = None
    official_domains: list[str] | None = None
    keywords: list[str] | None = None
    email_domains: list[str] | None = None
    active: bool | None = None
    notes: str | None = None
    case_sensitive: bool | None = None


class IngestIn(BaseModel):
    source_name: str = Field(min_length=2, max_length=200)
    title: str = Field(min_length=3, max_length=300)
    excerpt: str = Field(default="", max_length=2000)
    mention_type: str = Field(pattern="^(ransomware_claim|credential_exposure|access_sale|brand_reference|domain_reference|data_leak)$")
    country: str | None = None
    industry: str | None = None
    brand: str | None = None
    actor_name: str | None = None
    exposure_count: int | None = Field(default=None, ge=0, le=10_000_000)
    email_domain: str | None = Field(default=None, max_length=200)
    url: str | None = None
    discovered_at: datetime | None = None


class FeedPatch(BaseModel):
    url: str | None = None
    enabled: bool | None = None
    notes: str | None = None


def _end_of_day(value: str | None):
    parsed = parse_iso(value)
    if parsed and value and "T" not in value.strip() and len(value.strip()) <= 10:
        return parsed.replace(hour=23, minute=59, second=59)
    return parsed


def _filters(
    q: str | None = None,
    brand: str | None = None,
    country: str | None = None,
    source: str | None = None,
    industry: str | None = None,
    severity: str | None = None,
    application: str | None = None,
    kev_only: bool = False,
    date_from: str | None = None,
    date_to: str | None = None,
    ioc_type: str | None = None,
    tier: str | None = None,
    category: str | None = None,
    vendor: str | None = None,
    min_confidence: float | None = None,
    status: str | None = None,
    sort: str | None = None,
    window: str | None = None,
    cve_view: str | None = None,
    product: str | None = None,
    include_older: bool = False,
    include_low: bool = False,
    min_epss: float | None = None,
    since: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
) -> SearchFilters:
    return SearchFilters(
        q=q,
        brand=brand,
        country=country,
        source=source,
        industry=industry,
        severity=severity,
        application=application,
        kev_only=kev_only,
        date_from=parse_iso(date_from),
        date_to=_end_of_day(date_to),
        ioc_type=ioc_type,
        tier=tier,
        category=category,
        vendor=vendor,
        min_confidence=min_confidence,
        status=status,
        sort=sort,
        window=window,
        cve_view=cve_view,
        product=product,
        include_older=include_older,
        include_low=include_low,
        min_epss=min_epss,
        since=parse_iso(since),
        page=page,
        page_size=page_size,
    )


@router.get("/articles")
def articles(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_articles(db, filters)


@router.get("/articles/{article_id}")
def article(article_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    payload = get_article(db, article_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="Article not found")
    return payload


@router.get("/iocs")
def iocs(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_iocs(db, filters)


@router.get("/iocs/{ioc_id}")
def ioc(ioc_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    payload = get_ioc(db, ioc_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return payload


@router.get("/cves")
def cves(
    filters: SearchFilters = Depends(_filters),
    critical_only: bool = False,
    db: Session = Depends(get_db),
    _: Principal = Depends(require(READ_ROLES)),
):
    return list_cves(db, filters, critical_only=critical_only)


@router.get("/incidents")
def incidents(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    from app.queries import list_incidents

    return list_incidents(db, filters)


@router.get("/brands")
def brands(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_brands(db, filters)


@router.post("/brands", status_code=201)
def create_brand(
    body: BrandIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    if db.scalar(select(Brand).where(Brand.name == body.name.strip())):
        raise HTTPException(status_code=409, detail="Brand already exists")
    keywords = body.keywords or ([body.name.strip()] if len(body.name.strip()) >= 5 else [])
    if not keywords and not body.official_domains:
        raise HTTPException(status_code=422, detail="Provide a keyword of at least 5 characters or an official domain")
    brand = Brand(
        name=body.name.strip(),
        slug=slugify(body.name),
        sector=body.sector,
        official_domains=[item.lower().strip() for item in body.official_domains],
        keywords=keywords,
        email_domains=[item.lower().strip() for item in body.email_domains],
        case_sensitive=body.case_sensitive,
        active=True,
        discovered=False,
        notes=body.notes[:1000],
    )
    db.add(brand)
    db.flush()
    refresh_brand_risks(db)
    audit(db, principal, "create_brand", brand.slug, "", client_ip(request))
    return brand_dict(brand)


@router.patch("/brands/{brand_id}")
def patch_brand(
    brand_id: int,
    body: BrandPatch,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    brand = db.get(Brand, brand_id)
    if brand is None:
        raise HTTPException(status_code=404, detail="Brand not found")
    for field in ("sector", "official_domains", "keywords", "email_domains", "active", "notes", "case_sensitive"):
        value = getattr(body, field)
        if value is not None:
            setattr(brand, field, value)
    audit(db, principal, "update_brand", brand.slug, "", client_ip(request))
    return brand_dict(brand)


@router.get("/brands/{brand_id}/risk")
def brand_risk(brand_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    brand = db.get(Brand, brand_id)
    if brand is None:
        raise HTTPException(status_code=404, detail="Brand not found")
    from app.models import RiskAssessment

    risk = db.scalar(select(RiskAssessment).where(RiskAssessment.subject_type == "brand", RiskAssessment.subject_key == brand.slug))
    return brand_dict(brand, risk)


@router.get("/darkweb")
def darkweb(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_darkweb(db, filters)


@router.post("/darkweb/ingest", status_code=201)
def ingest(
    body: IngestIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    if body.excerpt and any(token in body.excerpt.lower() for token in ("password=", "passwd=")):
        body.excerpt = body.excerpt
    mention = ingest_observation(db, body.model_dump())
    audit(db, principal, "ingest_darkweb", mention.external_id, mention.mention_type, client_ip(request))
    from app.queries import darkweb_dict

    return darkweb_dict(mention)


@router.get("/phishing")
def phishing(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_phishing(db, filters)


@router.get("/actors")
def actors(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return list_actors(db, filters)


@router.get("/actors/{actor_id}")
def actor(actor_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    payload = get_actor(db, actor_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="Actor not found")
    return payload


@router.get("/feeds")
def feeds(db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    rows = db.scalars(select(Feed).order_by(Feed.category, Feed.name)).all()
    return {
        "items": [
            {
                "id": row.id,
                "name": row.name,
                "url": row.url,
                "category": row.category,
                "enabled": row.enabled,
                "notes": row.notes,
                "last_status": row.last_status,
                "last_error": row.last_error,
                "items_ingested": row.items_ingested,
                "last_new_count": row.last_new_count,
                "last_polled_at": iso(row.last_polled_at),
            }
            for row in rows
        ]
    }


@router.patch("/feeds/{feed_id}")
def patch_feed(
    feed_id: int,
    body: FeedPatch,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    feed = db.get(Feed, feed_id)
    if feed is None:
        raise HTTPException(status_code=404, detail="Feed not found")
    if body.url is not None:
        feed.url = body.url.strip()[:1000]
    if body.enabled is not None:
        feed.enabled = body.enabled
    if body.notes is not None:
        feed.notes = body.notes[:1000]
    audit(db, principal, "update_feed", feed.name, "", client_ip(request))
    return {"id": feed.id, "enabled": feed.enabled, "url": feed.url}


@router.get("/filters/options")
def filter_options(db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    from app.models import Application, Article, Brand
    from app.tagging import MENA_COUNTRIES, PRIORITY_INDUSTRIES

    brands = db.scalars(select(Brand.name).where(Brand.active.is_(True)).order_by(Brand.name)).all()
    sources = [item for item in db.scalars(select(Article.source).distinct()).all() if item]
    applications = db.scalars(
        select(Application.name)
        .where(Application.active.is_(True), Application.tier == "monitored")
        .order_by(Application.total_endpoints.desc())
        .limit(500)
    ).all()
    vendors = db.scalars(select(Application.vendor).where(Application.vendor != "").distinct()).all()
    return {
        "brands": list(brands),
        "applications": list(applications),
        "countries": list(MENA_COUNTRIES),
        "industries": sorted(PRIORITY_INDUSTRIES),
        "severities": ["critical", "high", "medium", "low", "informational"],
        "sources": sorted(set(sources)),
        "tiers": ["monitored", "low_priority", "ignored"],
        "categories": [
            "endpoint_security",
            "remote_access",
            "browser",
            "runtime",
            "office_productivity",
            "database",
            "os_package",
            "runtime_redistributable",
            "other",
        ],
        "vendors": sorted({item for item in vendors if item})[:200],
        "statuses": ["legitimate", "suspicious", "malicious"],
    }

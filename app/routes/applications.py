"""Application inventory API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.appmatch import explain, match_application
from app.database import get_db
from app.inventory import import_inventory
from app.models import Application, ApplicationArticle, ApplicationCve, ApplicationIoc, Article, CVE, IOC, ImportReport
from app.queries import SearchFilters
from app.routes.deps import OPERATORS, READ_ROLES, audit, client_ip, require
from app.routes.intel import _filters
from app.security import Principal
from app.timeutil import iso

router = APIRouter(prefix="/api/v1/applications", tags=["applications"])


class ApplicationIn(BaseModel):
    name: str = Field(min_length=2, max_length=300)
    vendor: str = Field(default="unknown", max_length=300)
    category: str = "other"
    criticality: int = Field(default=3, ge=1, le=5)
    total_endpoints: int = Field(default=0, ge=0)
    tier: str = "monitored"


class ApplicationPatch(BaseModel):
    tier: str | None = None
    monitored: bool | None = None
    muted: bool | None = None
    active: bool | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    notes: str | None = None


def _summary(row: Application) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "vendor": row.vendor,
        "category": row.category,
        "criticality": row.criticality,
        "total_endpoints": row.total_endpoints,
        "max_versions": row.max_versions,
        "tier": row.tier,
        "monitored": row.monitored,
        "muted": row.muted,
        "cpe_vendor": row.cpe_vendor,
        "cpe_product": row.cpe_product,
        "active": row.active,
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "updated_at": iso(row.updated_at),
    }


def _apply(stmt, filters: SearchFilters):
    if filters.tier:
        stmt = stmt.where(Application.tier == filters.tier)
    if filters.category:
        stmt = stmt.where(Application.category == filters.category)
    if filters.vendor:
        stmt = stmt.where(Application.vendor.ilike(filters.vendor.strip()))
    if filters.q:
        like = f"%{filters.q.strip()}%"
        stmt = stmt.where((Application.name.ilike(like)) | (Application.vendor.ilike(like)))
    if filters.application:
        stmt = stmt.where(Application.name.ilike(filters.application.strip()))
    if filters.severity:
        stmt = stmt.where(Application.risk_level == filters.severity.strip().lower())
    return stmt


@router.get("")
def list_applications(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    stmt = _apply(select(Application).where(Application.active.is_(True)), filters)
    if filters.kev_only or filters.min_confidence is not None or filters.date_from or filters.date_to:
        linked = select(ApplicationCve.application_id)
        if filters.kev_only:
            linked = linked.where(ApplicationCve.is_kev.is_(True))
        if filters.min_confidence is not None:
            linked = linked.where(ApplicationCve.confidence >= filters.min_confidence)
        if filters.date_from:
            linked = linked.where(ApplicationCve.first_seen >= filters.date_from)
        if filters.date_to:
            linked = linked.where(ApplicationCve.first_seen <= filters.date_to)
        stmt = stmt.where(Application.id.in_(linked))
    order = Application.total_endpoints.desc()
    if filters.sort == "risk":
        order = Application.risk_score.desc()
    rows = db.scalars(stmt.order_by(order)).all()
    page = max(1, filters.page)
    size = min(200, max(1, filters.page_size))
    start = (page - 1) * size
    return {
        "items": [_summary(row) for row in rows[start : start + size]],
        "total": len(rows),
        "page": page,
        "page_size": size,
        "active_filters": filters.active(),
    }


@router.get("/import-report")
def latest_import(db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    row = db.scalar(select(ImportReport).order_by(ImportReport.created_at.desc()))
    if row is None:
        return {"report": None}
    return {"created_at": iso(row.created_at), "rows_read": row.rows_read, "merged": row.merged, "report": row.report}


@router.post("/import")
async def upload_inventory(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    raw = await file.read()
    if len(raw) > 12_000_000:
        raise HTTPException(status_code=413, detail="Inventory file is too large")
    name = file.filename or "upload.csv"
    if name.lower().endswith(".xlsx"):
        report = import_inventory(db, content=raw, filename=name)
    else:
        report = import_inventory(db, text=raw.decode("utf-8-sig", errors="replace"), filename=name)
    audit(db, principal, "import_inventory", file.filename or "upload", str(report.get("merged")), client_ip(request))
    return report


@router.post("", status_code=201)
def create_application(
    body: ApplicationIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    row = Application(
        name=body.name.strip(),
        normalized_name=body.name.strip().casefold(),
        vendor=body.vendor.strip() or "unknown",
        normalized_vendor=(body.vendor.strip() or "unknown").casefold(),
        category=body.category,
        criticality=body.criticality,
        total_endpoints=body.total_endpoints,
        tier=body.tier,
        monitored=body.tier == "monitored",
        tier_locked=True,
        active=True,
    )
    db.add(row)
    db.flush()
    audit(db, principal, "create_application", row.name, row.tier, client_ip(request))
    return _summary(row)


@router.get("/template")
def inventory_template(_: Principal = Depends(require(READ_ROLES))):
    from fastapi.responses import Response

    body = "Name,Vendor,Version,Number of Versions,Number of Endpoints\nZoom,Zoom,5.15.2,1,10\n"
    return Response(content=body, media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="inventory-template.csv"'})


@router.get("/{application_id}")
def application_detail(application_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    row = db.get(Application, application_id)
    if row is None or not row.active:
        raise HTTPException(status_code=404, detail="Application not found")
    payload = _summary(row)
    payload["notes"] = row.notes
    payload["explanation"] = explain(db, row)
    payload["cves"] = [
        {
            "cve_id": link.cve_id,
            "match_type": link.match_type,
            "confidence": link.confidence,
            "cvss": link.cvss,
            "is_kev": link.is_kev,
            "version_unverified": link.version_unverified,
            "first_seen": iso(link.first_seen),
        }
        for link in db.scalars(select(ApplicationCve).where(ApplicationCve.application_id == row.id).order_by(ApplicationCve.cvss.desc())).all()
    ]
    payload["articles"] = []
    for link in db.scalars(select(ApplicationArticle).where(ApplicationArticle.application_id == row.id)).all():
        article = db.get(Article, link.article_id)
        if article:
            payload["articles"].append({"id": article.id, "title": article.title, "url": article.url, "published_at": iso(article.published_at), "source": article.source})
    payload["iocs"] = []
    for link in db.scalars(select(ApplicationIoc).where(ApplicationIoc.application_id == row.id)).all():
        ioc = db.get(IOC, link.ioc_id)
        if ioc:
            payload["iocs"].append({"type": ioc.ioc_type, "value": ioc.value, "cve_id": link.cve_id, "risk_level": ioc.risk_level})
    return payload


@router.patch("/{application_id}")
def patch_application(
    application_id: int,
    body: ApplicationPatch,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    row = db.get(Application, application_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Application not found")
    if body.tier is not None:
        if body.tier not in {"monitored", "low_priority", "ignored"}:
            raise HTTPException(status_code=422, detail="Tier must be monitored, low_priority, or ignored")
        row.tier = body.tier
        row.monitored = body.tier == "monitored"
        row.tier_locked = True
    if body.monitored is not None:
        row.monitored = body.monitored
        row.tier_locked = True
    if body.muted is not None:
        row.muted = body.muted
        if body.muted:
            row.monitored = False
            row.tier = "ignored"
            row.tier_locked = True
    if body.active is not None:
        row.active = body.active
    if body.criticality is not None:
        row.criticality = body.criticality
    if body.notes is not None:
        row.notes = body.notes[:1000]
    audit(db, principal, "update_application", row.name, row.tier, client_ip(request))
    return _summary(row)


@router.delete("/{application_id}")
def archive_application(
    application_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    row = db.get(Application, application_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Application not found")
    row.active = False
    row.monitored = False
    audit(db, principal, "archive_application", row.name, "", client_ip(request))
    return {"id": row.id, "active": False}


@router.post("/{application_id}/match")
def match_one(
    application_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    row = db.get(Application, application_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Application not found")
    result = match_application(db, row)
    audit(db, principal, "match_application", row.name, "", client_ip(request))
    return result

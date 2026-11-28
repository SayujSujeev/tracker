"""Dashboard, analyst chat, jobs, and file exports."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.chatbot import answer_question
from app.config import settings
from app.database import get_db
from app.errors import AppError
from app.exporters import (
    crowdstrike_csv,
    defender_csv,
    excel_report,
    executive_pdf,
    fortinet_text,
    json_package,
    paloalto_zip,
    parse_since,
    sentinel_csv,
    watchguard_csv,
)
from app.jobs import JOBS, enqueue_job, serialize_run
from app.models import AuditLog, JobRun
from app.queries import SearchFilters, dashboard, list_articles, list_iocs
from app.routes.deps import ADMINS, OPERATORS, READ_ROLES, REPORT_ROLES, audit, client_ip, require
from app.routes.intel import _filters
from app.security import Principal
from app.timeutil import iso

router = APIRouter(prefix="/api/v1", tags=["operations"])


class ChatIn(BaseModel):
    question: str = Field(min_length=2, max_length=20000)


def _file(content: bytes, media_type: str, filename: str) -> Response:
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-TIP-Advisory": "review-before-enforcement",
        },
    )


@router.get("/dashboard/summary")
def summary(filters: SearchFilters = Depends(_filters), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    return dashboard(db, filters)


@router.post("/chat")
def chat(body: ChatIn, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(READ_ROLES))):
    audit(db, principal, "chat", "question", body.question[:300], client_ip(request))
    return answer_question(db, body.question, user_email=principal.email, role=principal.role)


@router.get("/search")
def search(q: str = Query(min_length=2, max_length=300), db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    interpreted = answer_question(db, q)
    if interpreted["intent"] != "unknown":
        return interpreted
    filters = SearchFilters(q=q, page_size=25)
    return {
        "intent": "keyword",
        "answer": f"Keyword results for {q}.",
        "articles": list_articles(db, filters),
        "iocs": list_iocs(db, filters),
        "records": [],
        "columns": [],
    }


@router.get("/jobs")
def jobs(db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    from app.ops_status import collection_health

    health = {item["name"]: item for item in collection_health(db)}
    names = list(health) or list(JOBS)
    latest = {}
    for name in names:
        row = db.scalar(select(JobRun).where(JobRun.name == name).order_by(JobRun.started_at.desc()))
        latest[name] = None if row is None else {"status": row.status, "started_at": iso(row.started_at), "finished_at": iso(row.finished_at), "detail": row.detail[:500]}
    return {
        "interval_hours": settings.collect_interval_hours,
        "jobs": [
            {
                "name": name,
                "last_run": latest[name],
                "next_run": health.get(name, {}).get("next_run"),
                "schedule": health.get(name, {}).get("schedule"),
                "failure": health.get(name, {}).get("failure", False),
            }
            for name in names
        ],
    }


@router.post("/jobs/{name}", status_code=202)
def trigger(name: str, request: Request, principal: Principal = Depends(require(OPERATORS))):
    if name not in JOBS and name != "collect_cycle":
        raise HTTPException(status_code=404, detail="Unknown job")
    from app.database import session_scope

    with session_scope() as db:
        audit(db, principal, "run_job", name, "", client_ip(request))
    try:
        return enqueue_job(name)
    except AppError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown job") from exc


@router.get("/jobs/runs/{run_id}")
def job_run(run_id: int, db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    row = db.get(JobRun, run_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Run not found")
    return serialize_run(row)


@router.get("/exports/sentinel")
def export_sentinel(
    request: Request,
    since: str | None = None,
    include_demo: bool = False,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(OPERATORS)),
):
    audit(db, principal, "export", "sentinel", since or "all", client_ip(request))
    return _file(sentinel_csv(db, since=parse_since(since), include_demo=include_demo), "text/csv", "sentinel_watchlist.csv")


@router.get("/exports/defender")
def export_defender(request: Request, since: str | None = None, include_demo: bool = False, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    audit(db, principal, "export", "defender", since or "all", client_ip(request))
    return _file(defender_csv(db, since=parse_since(since), include_demo=include_demo), "text/csv", "defender_iocs.csv")


@router.get("/exports/crowdstrike")
def export_crowdstrike(request: Request, since: str | None = None, include_demo: bool = False, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    audit(db, principal, "export", "crowdstrike", since or "all", client_ip(request))
    return _file(crowdstrike_csv(db, since=parse_since(since), include_demo=include_demo), "text/csv", "crowdstrike_iocs.csv")


@router.get("/exports/watchguard")
def export_watchguard(request: Request, since: str | None = None, include_demo: bool = False, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    audit(db, principal, "export", "watchguard", since or "all", client_ip(request))
    return _file(watchguard_csv(db, since=parse_since(since), include_demo=include_demo), "text/csv", "watchguard_iocs.csv")


@router.get("/exports/paloalto")
def export_palo(request: Request, since: str | None = None, include_demo: bool = False, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    audit(db, principal, "export", "paloalto", since or "all", client_ip(request))
    return _file(paloalto_zip(db, since=parse_since(since), include_demo=include_demo), "application/zip", "paloalto_edl.zip")


@router.get("/exports/fortinet")
def export_fortinet(request: Request, since: str | None = None, include_demo: bool = False, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    audit(db, principal, "export", "fortinet", since or "all", client_ip(request))
    return _file(fortinet_text(db, since=parse_since(since), include_demo=include_demo), "text/plain", "fortinet_iocs.txt")


@router.get("/exports/excel")
def export_excel(request: Request, since: str | None = None, db: Session = Depends(get_db), principal: Principal = Depends(require(REPORT_ROLES))):
    audit(db, principal, "export", "excel", since or "all", client_ip(request))
    return _file(excel_report(db, since=parse_since(since)), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "intelligence_report.xlsx")


@router.get("/exports/pdf")
def export_pdf(request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(REPORT_ROLES))):
    audit(db, principal, "export", "pdf", "", client_ip(request))
    return _file(executive_pdf(db), "application/pdf", "executive_report.pdf")


@router.get("/exports/json")
def export_json(request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(REPORT_ROLES))):
    audit(db, principal, "export", "json", "", client_ip(request))
    return _file(json_package(db), "application/json", "intelligence_package.json")


@router.get("/providers/status")
def provider_status(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    from app.provider_status import snapshot

    return {"providers": snapshot(db)}


class SourcePatch(BaseModel):
    enabled: bool | None = None
    url: str | None = None
    notes: str | None = None
    confirm_tor: bool = False


@router.get("/sources")
def sources(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    from app.collectors.sources import source_dicts

    return {"items": source_dicts(db)}


@router.patch("/sources/{source_id}")
def patch_source(
    source_id: int,
    body: SourcePatch,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(ADMINS)),
):
    from app.models import IntelSource

    row = db.get(IntelSource, source_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Source not found")
    if body.enabled is not None:
        if body.enabled and row.kind == "tor" and not body.confirm_tor:
            raise HTTPException(status_code=400, detail="Enabling a Tor source requires confirmation that docs/DARKWEB_AND_TOR.md has been reviewed.")
        if body.enabled and row.kind == "tor" and not settings.tor_enabled:
            raise HTTPException(status_code=400, detail="TOR_ENABLED is false. Tor collection stays off.")
        row.enabled = body.enabled
    if body.url is not None:
        row.url = body.url[:2000]
    if body.notes is not None:
        row.notes = body.notes[:2000]
    audit(db, principal, "update_source", row.name, "enabled" if row.enabled else "disabled", client_ip(request))
    return {"id": row.id, "name": row.name, "enabled": row.enabled}


@router.post("/sources/{source_id}/test")
def test_source_route(
    source_id: int,
    request: Request,
    confirm_tor: bool = False,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require(ADMINS)),
):
    from app.collectors.sources import probe_source
    from app.models import IntelSource

    row = db.get(IntelSource, source_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Source not found")
    audit(db, principal, "test_source", row.name, "", client_ip(request))
    return probe_source(row, confirm_tor=confirm_tor)


@router.get("/alerts")
def alerts(db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    from app.models import Alert

    rows = db.scalars(select(Alert).order_by(Alert.created_at.desc()).limit(200)).all()
    new_count = sum(1 for row in rows if row.status == "new")
    return {
        "new": new_count,
        "items": [
            {"id": row.id, "kind": row.kind, "title": row.title, "detail": row.detail, "severity": row.severity, "status": row.status, "created_at": iso(row.created_at)}
            for row in rows
        ],
    }


class AlertPatch(BaseModel):
    status: str


@router.post("/alerts/{alert_id}/status")
def update_alert(alert_id: int, body: AlertPatch, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(OPERATORS))):
    from app.models import Alert

    row = db.get(Alert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if body.status not in {"new", "acknowledged", "resolved"}:
        raise HTTPException(status_code=422, detail="Status must be new, acknowledged, or resolved")
    row.status = body.status
    audit(db, principal, "alert", str(row.id), body.status, client_ip(request))
    return {"id": row.id, "status": row.status}


@router.post("/alerts/send-test")
def test_alert(request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(ADMINS))):
    from app.alerts import send_test_alert

    audit(db, principal, "test_alert", "alerts", "", client_ip(request))
    return send_test_alert()


@router.get("/settings/llm")
def llm_setting(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    from app.catalog import external_llm_allowed

    return {
        "provider": settings.llm_provider,
        "configured": bool(settings.openai_api_key or settings.azure_openai_key or settings.anthropic_api_key),
        "allow_external_llm": external_llm_allowed(db),
        "warning": "Tool results are sent to the provider. Keys stay on the server and are never shown.",
    }


class LlmSwitch(BaseModel):
    allow: bool


@router.post("/settings/llm")
def set_llm(body: LlmSwitch, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(ADMINS))):
    from app.models import PlatformSetting

    row = db.scalar(select(PlatformSetting).where(PlatformSetting.key == "allow_external_llm"))
    if row is None:
        row = PlatformSetting(key="allow_external_llm", value="false")
        db.add(row)
    row.value = "true" if body.allow else "false"
    audit(db, principal, "llm_switch", "allow_external_llm", row.value, client_ip(request))
    return {"allow_external_llm": body.allow}


@router.get("/search/product")
def product_search(q: str = Query(min_length=2, max_length=120), version: str = "", db: Session = Depends(get_db), _: Principal = Depends(require(READ_ROLES))):
    from app.product_search import search_product

    return search_product(db, q, version=version)


@router.get("/audit")
def audit_log(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(200)).all()
    return {
        "items": [
            {"actor": row.actor, "action": row.action, "resource": row.resource, "detail": row.detail, "ip": row.ip, "created_at": iso(row.created_at)}
            for row in rows
        ]
    }

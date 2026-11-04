"""Scheduled and on-demand collection jobs."""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from app.cache import cache
from app.collectors.brands import discover_brands
from app.collectors.darkweb import collect_darkweb
from app.collectors.news import collect_news
from app.collectors.phishing import scan_phishing
from app.collectors.vulns import collect_kev, collect_nvd
from app.config import settings
from app.database import init_db, session_scope
from app.enrichment import enrich_pending
from app.logging_config import setup_logging
from app.models import JobRun
from app.scoring import refresh_brand_risks
from app.teams import send_teams_summary
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


def _news(db: Session) -> dict:
    result = collect_news(db)
    result["risk"] = refresh_brand_risks(db)
    return result


def _cve(db: Session) -> dict:
    return collect_nvd(db)


def _kev(db: Session) -> dict:
    return collect_kev(db)


def _darkweb(db: Session) -> dict:
    result = collect_darkweb(db)
    result["risk"] = refresh_brand_risks(db)
    return result


def _phishing(db: Session) -> dict:
    result = scan_phishing(db, resolve=False, limit_per_brand=15)
    result["risk"] = refresh_brand_risks(db)
    return result


def _enrich(db: Session) -> dict:
    return enrich_pending(db)


def _brands(db: Session) -> dict:
    return discover_brands(db)


def _teams(db: Session) -> dict:
    return send_teams_summary(db)


def _risk(db: Session) -> dict:
    return refresh_brand_risks(db)


JOBS = {
    "news": _news,
    "cve": _cve,
    "kev": _kev,
    "darkweb": _darkweb,
    "phishing": _phishing,
    "enrich": _enrich,
    "brand_discovery": _brands,
    "teams_summary": _teams,
    "risk_refresh": _risk,
}


def run_job(name: str) -> dict:
    setup_logging()
    problems = settings.problems()
    if problems and settings.is_production:
        raise RuntimeError("; ".join(problems))
    init_db()
    from app.bootstrap import bootstrap

    with session_scope() as db:
        bootstrap(db)
        run = JobRun(name=name, started_at=utcnow(), status="running")
        db.add(run)
        db.flush()
        try:
            if name not in JOBS:
                raise KeyError(name)
            result = JOBS[name](db)
        except Exception as exc:
            logger.exception("Job %s failed", name)
            run.status = "error"
            run.detail = str(exc)[:2000]
            run.finished_at = utcnow()
            return {"status": "error", "job": name, "detail": run.detail}
        run.status = "success"
        run.detail = json.dumps(result, default=str)[:4000]
        run.finished_at = utcnow()
        cache.delete_prefix("dash:")
        return {"status": "success", "job": name, "result": result}

"""Scheduled and on-demand collection jobs.

Each job takes its own session. A lock has an owner and a heartbeat. Startup
clears locks whose owner process is gone. Run-now returns as soon as the row
is queued.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout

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
from app.timeutil import iso, utcnow

logger = logging.getLogger(__name__)
_LOCK_TTL = 120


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
    summary = send_teams_summary(db)
    try:
        from app.alerts import send_daily_digest

        summary["digest"] = send_daily_digest(db)
    except Exception:
        logger.exception("Daily alert digest failed")
        summary["digest"] = {"status": "error"}
    return summary


def _risk(db: Session) -> dict:
    return refresh_brand_risks(db)


def _applications(db: Session) -> dict:
    from app.appmatch import match_due

    return match_due(db, live_cve=False)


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
    "application_match": _applications,
}

CYCLE_JOBS = ["news", "cve", "kev", "darkweb", "phishing", "enrich", "application_match"]


def _counts(result: dict) -> tuple[int, int, int]:
    fetched = int(result.get("received") or result.get("fetched") or result.get("feeds") or result.get("applications") or 0)
    created = int(result.get("created") or result.get("stored") or result.get("new") or 0)
    updated = int(result.get("updated") or result.get("changed") or 0)
    return fetched, created, updated


def _mark(run_id: int, status: str, detail: str) -> None:
    with session_scope() as db:
        row = db.get(JobRun, run_id)
        if row is None:
            return
        row.status = status
        row.detail = detail[:4000]
        row.error_text = detail[:2000] if status in {"error", "skipped"} else ""
        row.finished_at = utcnow()


def _execute(name: str, run_id: int | None = None) -> dict:
    setup_logging()
    problems = settings.problems()
    if problems and settings.is_production:
        raise RuntimeError("; ".join(problems))
    init_db()
    from app.bootstrap import bootstrap

    started = time.perf_counter()
    with session_scope() as db:
        bootstrap(db)
        run = db.get(JobRun, run_id) if run_id else None
        if run is None:
            run = JobRun(name=name, started_at=utcnow(), status="running")
            db.add(run)
            db.flush()
        run.status = "running"
        run_key = run.id
        try:
            if name not in JOBS:
                raise KeyError(name)
            result = JOBS[name](db)
        except Exception as exc:
            logger.exception("Job %s failed", name)
            run.status = "error"
            run.error_text = str(exc)[:2000]
            run.detail = run.error_text
            run.finished_at = utcnow()
            run.duration_seconds = round(time.perf_counter() - started, 3)
            return {"status": "error", "job": name, "detail": run.error_text, "run_id": run_key}
        fetched, created, updated = _counts(result if isinstance(result, dict) else {})
        run.status = "success"
        run.items_fetched = fetched
        run.items_new = created
        run.items_updated = updated
        run.detail = json.dumps(result, default=str)[:4000]
        run.error_text = ""
        run.finished_at = utcnow()
        run.duration_seconds = round(time.perf_counter() - started, 3)
        cache.delete_prefix("dash:")
        return {"status": "success", "job": name, "result": result, "run_id": run_key}


def _execute_timed(name: str, run_id: int | None = None) -> dict:
    timeout = max(30, int(settings.job_timeout_seconds))
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_execute, name, run_id)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeout:
        detail = f"Timed out after {timeout} seconds"
        logger.error("Job %s %s", name, detail)
        if run_id:
            _mark(run_id, "error", detail)
        return {"status": "error", "job": name, "detail": detail, "run_id": run_id}
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _aggregate(results: dict) -> str:
    statuses = [item.get("status") for item in results.values()]
    if statuses and all(item == "success" for item in statuses):
        return "success"
    if any(item == "success" for item in statuses):
        return "partial"
    return "error"


def _hold(name: str, owner: str):
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(10):
            cache.heartbeat_lock(f"job:{name}", owner, _LOCK_TTL)

    threading.Thread(target=beat, name=f"lock-{name}", daemon=True).start()
    return stop


def _cycle(owner: str, run_id: int | None) -> dict:
    started = time.perf_counter()
    results = {}
    for child in CYCLE_JOBS:
        if not cache.acquire_lock(f"job:{child}", _LOCK_TTL, owner=owner):
            results[child] = {"status": "skipped", "job": child, "detail": "Another run is already in progress"}
            continue
        try:
            results[child] = _execute_timed(child)
        except Exception as exc:
            logger.exception("Job %s failed inside the collection cycle", child)
            results[child] = {"status": "error", "job": child, "detail": str(exc)[:500]}
        finally:
            cache.release_lock(f"job:{child}", owner=owner)
    status = _aggregate(results)
    _store_cycle(results, status, run_id, time.perf_counter() - started)
    try:
        from app.alerts import evaluate_alerts

        with session_scope() as db:
            evaluate_alerts(db)
    except Exception:
        logger.exception("Alert evaluation failed")
    cache.delete_prefix("dash:")
    logger.info("collect_cycle finished with status %s", status)
    return {"status": status, "job": "collect_cycle", "result": results, "run_id": run_id}


def _store_cycle(results: dict, status: str, run_id: int | None, duration: float) -> None:
    init_db()
    failed = [name for name, item in results.items() if item.get("status") != "success"]
    detail = json.dumps({"status": status, "failed": failed, "jobs": list(results)}, default=str)[:4000]
    with session_scope() as db:
        row = db.get(JobRun, run_id) if run_id else None
        if row is None:
            row = JobRun(name="collect_cycle", started_at=utcnow())
            db.add(row)
        row.status = status
        row.detail = detail
        row.error_text = ", ".join(failed)[:2000]
        row.finished_at = utcnow()
        row.duration_seconds = round(duration, 3)
        row.items_new = sum(int((item.get("result") or {}).get("created") or (item.get("result") or {}).get("stored") or 0) for item in results.values() if isinstance(item, dict))
        row.items_updated = sum(int((item.get("result") or {}).get("updated") or 0) for item in results.values() if isinstance(item, dict))


def run_job(name: str, *, owner: str | None = None, run_id: int | None = None) -> dict:
    if name != "collect_cycle" and name not in JOBS:
        raise KeyError(name)
    owner = owner or f"job:{uuid.uuid4().hex}"
    if not cache.acquire_lock(f"job:{name}", _LOCK_TTL, owner=owner):
        detail = "Another run is already in progress"
        if run_id:
            _mark(run_id, "skipped", detail)
        return {"status": "skipped", "job": name, "detail": detail, "run_id": run_id}
    stop = _hold(name, owner)
    try:
        if name == "collect_cycle":
            return _cycle(owner, run_id)
        return _execute_timed(name, run_id)
    finally:
        stop.set()
        cache.release_lock(f"job:{name}", owner=owner)


def enqueue_job(name: str) -> dict:
    if name != "collect_cycle" and name not in JOBS:
        raise KeyError(name)
    init_db()
    with session_scope() as db:
        run = JobRun(name=name, status="queued", started_at=utcnow(), detail="accepted")
        db.add(run)
        db.flush()
        run_id = run.id
    threading.Thread(
        target=run_job,
        kwargs={"name": name, "owner": f"api:{uuid.uuid4().hex}", "run_id": run_id},
        name=f"run-{name}",
        daemon=True,
    ).start()
    return {"status": "accepted", "run_id": run_id, "job": name}


def serialize_run(row: JobRun) -> dict:
    return {
        "id": row.id,
        "name": row.name,
        "status": row.status,
        "started_at": iso(row.started_at),
        "finished_at": iso(row.finished_at),
        "detail": (row.detail or "")[:2000],
        "items_fetched": row.items_fetched or 0,
        "items_new": row.items_new or 0,
        "items_updated": row.items_updated or 0,
        "duration_seconds": row.duration_seconds or 0,
        "error_text": (row.error_text or "")[:1000],
    }


def catch_up_if_stale() -> dict | None:
    """Run one cycle when the last success is older than the collection interval."""
    from sqlalchemy import select

    init_db()
    with session_scope() as db:
        row = db.scalar(
            select(JobRun)
            .where(JobRun.name == "collect_cycle", JobRun.status == "success")
            .order_by(JobRun.finished_at.desc())
        )
        stale = row is None or row.finished_at is None or utcnow() - row.finished_at >= settings.interval_delta()
    if not stale:
        logger.info("Collection is inside the interval. Catch-up skipped.")
        return None
    logger.info("Last successful cycle is stale. Starting a catch-up cycle.")
    return run_job("collect_cycle", owner=f"scheduler:{uuid.uuid4().hex}")

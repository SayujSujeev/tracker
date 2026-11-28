"""Collection health for the dashboard and the jobs page."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import JobRun
from app.timeutil import iso, utcnow

SCHEDULES = {
    "collect_cycle": "interval",
    "news": "interval",
    "cve": "interval",
    "kev": "interval",
    "darkweb": "interval",
    "phishing": "interval",
    "enrich": "interval",
    "application_match": "interval",
    "teams_summary": "daily 08:00 Asia/Kuwait",
    "risk_refresh": "daily 07:30 Asia/Kuwait",
    "brand_discovery": "weekly",
}


def collection_health(db: Session) -> list[dict]:
    from app.jobs import JOBS

    hours = settings.collect_interval_hours
    items = []
    names = list(JOBS)
    if "collect_cycle" not in names:
        names = ["collect_cycle", *names]
    for name in names:
        row = db.scalar(select(JobRun).where(JobRun.name == name).order_by(JobRun.started_at.desc()))
        schedule = SCHEDULES.get(name, "manual")
        next_run = None
        if row and row.finished_at and schedule == "interval":
            next_run = iso(row.finished_at + timedelta(hours=hours))
        items.append(
            {
                "name": name,
                "schedule": f"every {hours} hours" if schedule == "interval" else schedule,
                "last_status": row.status if row else "never",
                "last_started": iso(row.started_at) if row else None,
                "last_finished": iso(row.finished_at) if row else None,
                "next_run": next_run,
                "detail": (row.detail or "")[:300] if row else "",
                "failure": bool(row and row.status == "error"),
                "items_new": getattr(row, "items_new", 0) if row else 0,
                "items_updated": getattr(row, "items_updated", 0) if row else 0,
                "duration_seconds": getattr(row, "duration_seconds", 0) if row else 0,
                "error_text": (getattr(row, "error_text", "") or "")[:300] if row else "",
            }
        )
    return items


def collection_freshness(db: Session) -> dict:
    """Warn when news, CVE, and KEV have not all succeeded inside twice the interval."""
    limit = settings.interval_delta() * 2
    stale = []
    newest = None
    for name in ("news", "cve", "kev"):
        row = db.scalar(select(JobRun).where(JobRun.name == name, JobRun.status == "success").order_by(JobRun.finished_at.desc()))
        if row is None or row.finished_at is None or utcnow() - row.finished_at > limit:
            stale.append(name)
            continue
        if newest is None or row.finished_at > newest:
            newest = row.finished_at
    message = ""
    if stale:
        message = (
            f"No successful {', '.join(stale)} collection within {limit}. "
            "Automatic collection needs an always-on host. Use Run now after the scheduler is up."
        )
    return {
        "stale": bool(stale),
        "stale_jobs": stale,
        "message": message,
        "as_of": iso(newest),
        "interval_seconds": int(settings.interval_delta().total_seconds()),
    }

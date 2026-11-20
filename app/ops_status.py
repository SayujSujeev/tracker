"""Collection health for the dashboard and the jobs page."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import JobRun
from app.timeutil import iso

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
            }
        )
    return items

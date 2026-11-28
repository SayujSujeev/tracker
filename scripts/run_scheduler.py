"""In-process scheduler. Use this process, cron, or Windows Task Scheduler — not all three for the same job."""

from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from apscheduler.schedulers.background import BackgroundScheduler  # noqa: E402

from app.cache import cache  # noqa: E402
from app.config import settings  # noqa: E402
from app.jobs import catch_up_if_stale, run_job  # noqa: E402
from app.logging_config import setup_logging  # noqa: E402


def _safe(name: str):
    def inner() -> None:
        run_job(name)

    return inner


def main() -> None:
    setup_logging()
    cache.clear_locks_for_role("scheduler")
    zone = ZoneInfo(settings.timezone)
    scheduler = BackgroundScheduler(timezone=zone)
    interval = settings.interval_delta()
    grace = max(6 * 3600, int(interval.total_seconds()))
    trigger = {"minutes": settings.collect_interval_minutes} if settings.collect_interval_minutes > 0 else {"hours": max(1, int(settings.collect_interval_hours))}
    scheduler.add_job(
        _safe("collect_cycle"),
        "interval",
        start_date=datetime.now(zone) + interval,
        id="collect_cycle",
        coalesce=True,
        max_instances=1,
        misfire_grace_time=grace,
        replace_existing=True,
        **trigger,
    )
    scheduler.add_job(_safe("brand_discovery"), "cron", day_of_week="sun", hour=4, minute=0, id="brand_discovery", coalesce=True, max_instances=1, replace_existing=True)
    scheduler.add_job(_safe("risk_refresh"), "cron", hour=7, minute=30, id="risk_refresh", coalesce=True, max_instances=1, replace_existing=True)
    scheduler.add_job(
        _safe("teams_summary"),
        "cron",
        hour=settings.teams_summary_hour,
        minute=settings.teams_summary_minute,
        id="teams_summary",
        coalesce=True,
        max_instances=1,
        replace_existing=True,
    )
    scheduler.start()
    catch_up_if_stale()
    print(
        f"Scheduler running in {settings.timezone}. Collection every {settings.collect_interval_hours} hours. "
        f"Daily Teams brief at {settings.teams_summary_hour:02d}:{settings.teams_summary_minute:02d}."
    )
    try:
        while True:
            time.sleep(60)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    main()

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

from app.config import settings  # noqa: E402
from app.jobs import run_job  # noqa: E402
from app.logging_config import setup_logging  # noqa: E402


def _safe(name: str):
    def inner() -> None:
        run_job(name)

    return inner


def main() -> None:
    setup_logging()
    zone = ZoneInfo(settings.timezone)
    scheduler = BackgroundScheduler(timezone=zone)
    start = datetime.now(zone) + timedelta(minutes=3)
    scheduler.add_job(_safe("news"), "interval", hours=1, start_date=start, id="news", coalesce=True, max_instances=1, misfire_grace_time=3600, replace_existing=True)
    scheduler.add_job(_safe("cve"), "interval", hours=6, start_date=start, id="cve", coalesce=True, max_instances=1, misfire_grace_time=3600, replace_existing=True)
    scheduler.add_job(_safe("kev"), "interval", hours=6, start_date=start + timedelta(minutes=10), id="kev", coalesce=True, max_instances=1, misfire_grace_time=3600, replace_existing=True)
    scheduler.add_job(_safe("darkweb"), "interval", hours=2, start_date=start, id="darkweb", coalesce=True, max_instances=1, misfire_grace_time=3600, replace_existing=True)
    scheduler.add_job(_safe("enrich"), "interval", minutes=30, start_date=start, id="enrich", coalesce=True, max_instances=1, misfire_grace_time=900, replace_existing=True)
    scheduler.add_job(_safe("phishing"), "cron", hour=6, minute=15, id="phishing", coalesce=True, max_instances=1, replace_existing=True)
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
    print(f"Scheduler running in {settings.timezone}. Daily Teams brief at {settings.teams_summary_hour:02d}:{settings.teams_summary_minute:02d}.")
    try:
        while True:
            time.sleep(60)
    except (KeyboardInterrupt, SystemExit):
        scheduler.shutdown()


if __name__ == "__main__":
    main()

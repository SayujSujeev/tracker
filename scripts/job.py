"""Run one collection job. Used by cron and Windows Task Scheduler."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.jobs import JOBS, run_job  # noqa: E402


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in JOBS:
        names = ", ".join(JOBS)
        print(f"Usage: python scripts/job.py <{'|'.join(JOBS)}>", file=sys.stderr)
        print(f"Known jobs: {names}", file=sys.stderr)
        sys.exit(2)
    result = run_job(sys.argv[1])
    print(json.dumps(result, default=str, indent=2))
    if result.get("status") == "error":
        sys.exit(1)


if __name__ == "__main__":
    main()

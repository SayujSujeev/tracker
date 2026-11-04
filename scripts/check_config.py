"""Print configuration problems without starting collectors."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402


def main() -> None:
    problems = settings.problems()
    print(f"ENV={settings.env}")
    print(f"Database={settings.resolved_database_url}")
    print(f"Demo data={'on' if settings.demo_enabled else 'off'}")
    if not problems:
        print("No configuration problems found.")
        return
    for problem in problems:
        print(f"PROBLEM: {problem}")
    if settings.is_production:
        sys.exit(1)


if __name__ == "__main__":
    main()

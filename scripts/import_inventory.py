"""Import data/inputs/app-inventory.csv. Safe to run more than once."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.appmatch import map_cpes, match_due  # noqa: E402
from app.bootstrap import bootstrap  # noqa: E402
from app.database import init_db, session_scope  # noqa: E402
from app.inventory import import_inventory  # noqa: E402


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data" / "inputs" / "app-inventory.csv"
    live = "--offline" not in sys.argv
    if not path.exists():
        raise SystemExit(f"Inventory file not found: {path}")
    init_db()
    with session_scope() as db:
        bootstrap(db)
        report = import_inventory(db, path=path)
        if live:
            report["cpe"] = map_cpes(db)
            report["matching"] = match_due(db, live_cve=True, include_low_priority=False)
        else:
            report["matching"] = match_due(db, live_cve=False, include_low_priority=False)
        report["matching"]["note"] = "Low-priority applications stay on the daily cycle and were not matched in this import."
    print(json.dumps(report, indent=2, default=str))


if __name__ == "__main__":
    main()

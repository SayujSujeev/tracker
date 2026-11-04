"""Write PostgreSQL DDL from the SQLAlchemy models."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy.dialects import postgresql  # noqa: E402
from sqlalchemy.schema import CreateTable  # noqa: E402

from app.database import Base  # noqa: E402
from app import models  # noqa: E402, F401


def main() -> None:
    dialect = postgresql.dialect()
    parts = ["-- Generated from app/models.py. Do not edit by hand.", ""]
    for table in Base.metadata.sorted_tables:
        parts.append(str(CreateTable(table).compile(dialect=dialect)).rstrip() + ";")
        parts.append("")
    target = ROOT / "deploy" / "postgres" / "schema.sql"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(parts), encoding="utf-8")
    print(target)


if __name__ == "__main__":
    main()

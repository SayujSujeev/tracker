"""Nightly logical backup. Reads DATABASE_URL or the Compose service name."""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def main() -> None:
    target = Path(os.environ.get("BACKUP_DIR", "data/backups"))
    target.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = target / f"tip-{stamp}.sql"
    url = os.environ.get("DATABASE_URL", "")
    if url.startswith("sqlite"):
        print("SQLite files are copied by backing up the data directory. This script dumps PostgreSQL.")
        return
    command = ["pg_dump", "--format=plain", "--no-owner", "--file", str(destination)]
    if url:
        command.append(url.replace("postgresql+psycopg://", "postgresql://"))
    else:
        command.extend(["-h", os.environ.get("PGHOST", "postgres"), "-U", os.environ.get("PGUSER", "tip"), "-d", os.environ.get("PGDATABASE", "tip")])
    subprocess.run(command, check=True)
    print(destination)


if __name__ == "__main__":
    main()

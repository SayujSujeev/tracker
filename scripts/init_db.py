"""Create tables, the first administrator, and optional sample intelligence."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.bootstrap import bootstrap  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import init_db, session_scope  # noqa: E402
from app.logging_config import setup_logging  # noqa: E402


def main() -> None:
    setup_logging()
    init_db()
    with session_scope() as db:
        bootstrap(db)
    print(f"Database ready ({settings.resolved_database_url}).")
    print(f"Administrator email: {settings.admin_email}")
    password_file = Path(settings.data_dir) / "initial_admin_password.txt"
    key_file = Path(settings.data_dir) / "initial_api_key.txt"
    if settings.admin_password:
        print("Administrator password was taken from ADMIN_PASSWORD.")
    elif password_file.exists():
        print(f"A generated administrator password is in {password_file}")
    if key_file.exists():
        print(f"The initial API key is in {key_file}")
    if settings.demo_enabled:
        print("Sample intelligence is loaded. Set ENV=production and SEED_DEMO=false for live-only data.")


if __name__ == "__main__":
    main()

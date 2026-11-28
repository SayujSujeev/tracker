"""Run one live analyst question when a provider key is configured. Otherwise exit without calling a provider."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.llmchat import configured  # noqa: E402


def main() -> int:
    if not configured():
        print("No LLM provider key is configured. Skipping the live call.")
        return 0
    from app.database import init_db, session_scope
    from app.llmchat import answer_with_tools

    init_db()
    with session_scope() as db:
        result = answer_with_tools(db, "What changed in the last 4 hours?", user_email="manual-check", role="admin")
    print((result or {}).get("answer", "")[:500])
    return 0


if __name__ == "__main__":
    sys.exit(main())

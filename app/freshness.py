"""Time windows shared by the API, the dashboard, and the analyst chat."""

from __future__ import annotations

from datetime import datetime, timedelta

from app.timeutil import utcnow

WINDOWS = {
    "4h": timedelta(hours=4),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
    "all": None,
}

LABELS = {
    "4h": "Last 4 hours",
    "24h": "Last 24 hours",
    "7d": "Last 7 days",
    "30d": "Last 30 days",
    "90d": "Last 90 days",
    "all": "All time",
}


def canonical_window(value: str | None, default: str = "30d") -> str:
    text = (value or "").strip().lower().replace(" ", "")
    aliases = {
        "last4hours": "4h",
        "4hours": "4h",
        "last24hours": "24h",
        "24hours": "24h",
        "1d": "24h",
        "last7days": "7d",
        "7days": "7d",
        "last30days": "30d",
        "30days": "30d",
        "last90days": "90d",
        "90days": "90d",
        "alltime": "all",
        "": default,
    }
    if text in WINDOWS:
        return text
    return aliases.get(text, default)


def window_start(value: str | None, default: str = "30d") -> datetime | None:
    name = canonical_window(value, default)
    delta = WINDOWS[name]
    if delta is None:
        return None
    return utcnow() - delta

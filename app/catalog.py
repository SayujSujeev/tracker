"""Reference rows added by the v3 upgrade: feeds, alert rules, and the LLM switch."""

from __future__ import annotations

from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import ROOT
from app.models import AlertRule, Feed, PlatformSetting

DEFAULT_RULES = (
    ("New KEV match", "kev_match", 0, "A CISA KEV entry matches a monitored application."),
    ("High CVE on a monitored application", "cve_threshold", 7, "CVSS or EPSS crosses the configured threshold."),
    ("Ransomware or leak claim", "ransomware_claim", 0, "A claim matches a brand or a priority MENA industry."),
    ("Lookalike domain", "lookalike", 0.7, "A lookalike domain is above the confidence threshold."),
    ("Collection stale", "collection_stale", 0, "News, CVE, or KEV collection is older than twice the interval."),
)


def load_feed_catalog() -> list[dict]:
    path = Path(ROOT) / "config" / "feeds.yaml"
    if not path.exists():
        return []
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return list(payload.get("feeds") or [])


def ensure_catalog(db: Session) -> None:
    for item in load_feed_catalog():
        name = (item.get("name") or "").strip()
        if not name or db.scalar(select(Feed.id).where(Feed.name == name)):
            continue
        db.add(
            Feed(
                name=name[:200],
                url=(item.get("url") or "")[:2000],
                category=(item.get("category") or "advisory")[:40],
                enabled=bool(item.get("enabled", True)) and bool((item.get("url") or "").strip()),
                notes=(item.get("notes") or "")[:500],
            )
        )
    for name, kind, threshold, notes in DEFAULT_RULES:
        if db.scalar(select(AlertRule.id).where(AlertRule.name == name)):
            continue
        db.add(AlertRule(name=name, kind=kind, enabled=True, threshold=threshold, notes=notes))
    if db.scalar(select(PlatformSetting.id).where(PlatformSetting.key == "allow_external_llm")) is None:
        db.add(PlatformSetting(key="allow_external_llm", value="false"))
    db.flush()


def external_llm_allowed(db: Session) -> bool:
    row = db.scalar(select(PlatformSetting).where(PlatformSetting.key == "allow_external_llm"))
    if row is None:
        return False
    return row.value.strip().lower() in {"1", "true", "yes", "on"}

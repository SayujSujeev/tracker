"""Hourly collection from configured public RSS and advisory feeds."""

from __future__ import annotations

import logging
from time import struct_time

import feedparser
from bs4 import BeautifulSoup
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.http import fetch_bytes
from app.models import Feed
from app.pipeline import ingest_article
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


def _plain(value: str) -> str:
    if not value:
        return ""
    return BeautifulSoup(value, "html.parser").get_text(" ", strip=True)


def _published(entry) -> object:
    parsed = getattr(entry, "published_parsed", None) or getattr(entry, "updated_parsed", None)
    if isinstance(parsed, struct_time):
        from datetime import datetime, timezone

        return datetime(*parsed[:6], tzinfo=timezone.utc).replace(tzinfo=None)
    return utcnow()


def _author(entry, feed_title: str) -> str:
    author = getattr(entry, "author", "") or ""
    if not author and getattr(entry, "authors", None):
        author = entry.authors[0].get("name", "") if isinstance(entry.authors[0], dict) else ""
    return (author or feed_title or "")[:200]


def collect_news(db: Session) -> dict:
    feeds = db.scalars(select(Feed).where(Feed.enabled.is_(True))).all()
    created = updated = unchanged = 0
    errors = []
    for feed in feeds:
        feed.last_polled_at = utcnow()
        if not (feed.url or "").strip():
            feed.last_status = "skipped"
            feed.last_error = "No URL configured"
            continue
        try:
            payload = fetch_bytes(feed.url, max_bytes=2_000_000)
            parsed = feedparser.parse(payload)
            if getattr(parsed, "bozo", False) and not parsed.entries:
                raise ValueError(getattr(parsed, "bozo_exception", "Unreadable feed"))
            ingested = 0
            newest = ""
            for entry in parsed.entries[:50]:
                link = (getattr(entry, "link", "") or "").strip()
                title = _plain(getattr(entry, "title", "") or "")
                if not link or not title:
                    continue
                if not newest:
                    newest = link
                if feed.last_seen_entry and link == feed.last_seen_entry:
                    break
                body = _plain(getattr(entry, "content", [{}])[0].get("value", "") if getattr(entry, "content", None) else "")
                summary = _plain(getattr(entry, "summary", "") or body[:500])
                status = ingest_article(
                    db,
                    source=feed.name,
                    feed_name=feed.name,
                    author=_author(entry, parsed.feed.get("title", feed.name) if getattr(parsed, "feed", None) else feed.name),
                    title=title,
                    url=link,
                    published_at=_published(entry),
                    content=body or summary,
                    summary=summary,
                )
                ingested += status in {"created", "updated"}
                if status == "created":
                    created += 1
                elif status == "updated":
                    updated += 1
                elif status == "unchanged":
                    unchanged += 1
            feed.items_ingested = (feed.items_ingested or 0) + ingested
            feed.last_status = "ok"
            feed.last_error = ""
            if newest:
                feed.last_seen_entry = newest[:1000]
        except Exception as exc:
            logger.warning("Feed %s failed: %s", feed.name, exc)
            feed.last_status = "error"
            feed.last_error = str(exc)[:500]
            errors.append({"feed": feed.name, "error": feed.last_error})
    return {
        "feeds": len(feeds),
        "created": created,
        "updated": updated,
        "unchanged": unchanged,
        "errors": errors,
    }

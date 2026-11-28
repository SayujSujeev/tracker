"""Collection from configured public RSS and advisory feeds.

Every cycle reads each enabled feed and inserts items that have not been seen.
Identity is the entry GUID or a hash of the canonical URL. The collector does
not stop at the previous first entry, because feeds are not always newest-first.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime
from time import struct_time
from urllib.parse import urlsplit, urlunsplit

import feedparser
from bs4 import BeautifulSoup
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.http import fetch_bytes
from app.models import Article, Feed
from app.pipeline import ingest_article
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


def _plain(value: str) -> str:
    if not value:
        return ""
    return BeautifulSoup(value, "html.parser").get_text(" ", strip=True)


def canonical_url(url: str) -> str:
    parts = urlsplit((url or "").strip())
    if not parts.scheme or not parts.netloc:
        return (url or "").strip()
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


def url_hash(url: str) -> str:
    return hashlib.sha256(canonical_url(url).encode("utf-8")).hexdigest()


def _published(entry) -> tuple[datetime, bool]:
    parsed = getattr(entry, "published_parsed", None) or getattr(entry, "updated_parsed", None)
    if isinstance(parsed, struct_time) and parsed.tm_year > 1990:
        return datetime(*parsed[:6]), False
    return utcnow(), True


def _guid(entry, link: str) -> str:
    raw = getattr(entry, "id", "") or getattr(entry, "guid", "") or ""
    return str(raw or link)[:500]


def _author(entry, feed_title: str) -> str:
    author = getattr(entry, "author", "") or ""
    if not author and getattr(entry, "authors", None):
        author = entry.authors[0].get("name", "") if isinstance(entry.authors[0], dict) else ""
    return (author or feed_title or "")[:200]


def _existing(db: Session, *, guid: str, link: str, digest: str) -> Article | None:
    clauses = [Article.url == link]
    if guid:
        clauses.append(Article.guid == guid)
    if digest:
        clauses.append(Article.url_hash == digest)
    return db.scalar(select(Article).where(or_(*clauses)))


def collect_news(db: Session) -> dict:
    feeds = db.scalars(select(Feed).where(Feed.enabled.is_(True))).all()
    created = updated = unchanged = 0
    per_feed = []
    errors = []
    for feed in feeds:
        feed.last_polled_at = utcnow()
        if not (feed.url or "").strip():
            feed.last_status = "skipped"
            feed.last_error = "No URL configured"
            per_feed.append({"feed": feed.name, "new": 0, "status": "skipped"})
            continue
        try:
            payload = fetch_bytes(feed.url, max_bytes=8_000_000)
            parsed = feedparser.parse(payload)
            if getattr(parsed, "bozo", False) and not parsed.entries:
                raise ValueError(str(getattr(parsed, "bozo_exception", "Unreadable feed"))[:300])
            feed_new = 0
            seen_links = set()
            for entry in parsed.entries:
                link = canonical_url(getattr(entry, "link", "") or "")
                title = _plain(getattr(entry, "title", "") or "")
                if not link or not title or link in seen_links:
                    continue
                seen_links.add(link)
                guid = _guid(entry, link)
                digest = url_hash(link)
                published, missing = _published(entry)
                fetched = utcnow()
                body = _plain(getattr(entry, "content", [{}])[0].get("value", "") if getattr(entry, "content", None) else "")
                summary = _plain(getattr(entry, "summary", "") or body[:500])
                before = _existing(db, guid=guid, link=link[:1000], digest=digest)
                status = ingest_article(
                    db,
                    source=feed.name,
                    feed_name=feed.name,
                    author=_author(entry, parsed.feed.get("title", feed.name) if getattr(parsed, "feed", None) else feed.name),
                    title=title,
                    url=link[:1000],
                    published_at=published,
                    content=body or summary,
                    summary=summary,
                    fetched_at=fetched,
                    date_missing=missing,
                    guid=guid,
                    url_hash=digest,
                )
                if before is None and status == "created":
                    created += 1
                    feed_new += 1
                elif status == "updated":
                    updated += 1
                else:
                    unchanged += 1
            feed.items_ingested = (feed.items_ingested or 0) + feed_new
            feed.last_new_count = feed_new
            feed.last_status = "ok"
            feed.last_error = ""
            per_feed.append({"feed": feed.name, "new": feed_new, "status": "ok", "entries": len(parsed.entries)})
        except Exception as exc:
            logger.warning("Feed %s failed: %s", feed.name, exc)
            feed.last_status = "error"
            feed.last_error = str(exc)[:500]
            errors.append({"feed": feed.name, "error": feed.last_error})
            per_feed.append({"feed": feed.name, "new": 0, "status": "error"})
    return {
        "feeds": len(feeds),
        "created": created,
        "updated": updated,
        "unchanged": unchanged,
        "new": created,
        "per_feed": per_feed,
        "errors": errors,
    }

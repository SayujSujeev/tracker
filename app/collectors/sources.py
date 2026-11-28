"""Clearnet disclosure feeds and an optional Tor metadata collector.

Sources are disabled until an administrator enables them. Tor collection is
separately off until TOR_ENABLED is true. No logins, file dumps, or passwords.
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

import feedparser
from bs4 import BeautifulSoup
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.darkweb import _external_id, store_claim_rows
from app.config import settings
from app.http import fetch_bytes, fetch_json
from app.matching import match_brands
from app.models import Brand, DarkWebMention, IntelSource
from app.ratelimit import RANSOM_LIMITER, TOR_LIMITER
from app.redact import redact, safe_url
from app.timeutil import utcnow

logger = logging.getLogger(__name__)

DEFAULT_SOURCES = [
    {
        "name": "ransomware.live",
        "kind": "clearnet",
        "url": "https://api.ransomware.live/v2/recentvictims",
        "notes": "Public victim-claim API. Rows are unverified. The leak site is not opened.",
    },
    {
        "name": "ransomwatch",
        "kind": "clearnet",
        "url": "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json",
        "notes": "Public clearnet index of claimed posts. Metadata only.",
    },
    {
        "name": "cisa-advisories",
        "kind": "clearnet",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "notes": "US government advisory feed.",
    },
    {
        "name": "breach-news",
        "kind": "clearnet",
        "url": "https://www.databreaches.net/feed/",
        "notes": "Public breach-notification reporting. Article text only.",
    },
    {
        "name": "paste-mirror",
        "kind": "clearnet",
        "url": "",
        "notes": "Set a public paste or Telegram mirror URL only after legal review. Text excerpt only. Passwords are redacted.",
    },
    {
        "name": "tor-victim-listings",
        "kind": "tor",
        "url": "",
        "notes": "One or more public victim-listing onion URLs, one per line. Enable only after the checks in docs/DARKWEB_AND_TOR.md. No login, marketplace, or file download.",
    },
]

FILE_EXTENSIONS = (".zip", ".rar", ".7z", ".exe", ".dll", ".csv", ".sql", ".pdf", ".tar", ".gz")


def probe_source(source: IntelSource, *, confirm_tor: bool = False) -> dict:
    """Fetch a small public response so an administrator can see whether a source answers. The body is not stored."""
    if source.kind == "tor" and not confirm_tor:
        return {"ok": False, "error": "Confirm that docs/DARKWEB_AND_TOR.md has been reviewed before testing a Tor source."}
    if source.kind == "tor" and not settings.tor_enabled:
        return {"ok": False, "error": "TOR_ENABLED is false. Tor collection stays off."}
    if not (source.url or "").strip():
        return {"ok": False, "error": "This source has no URL yet."}
    try:
        payload = fetch_bytes(source.url, max_bytes=400_000, timeout=20, proxy=settings.tor_proxy_url if source.kind == "tor" else None)
    except Exception as exc:
        source.last_status = "error"
        source.last_error = str(exc)[:300]
        return {"ok": False, "error": source.last_error}
    source.last_status = "ok"
    source.last_error = ""
    source.last_success_at = utcnow()
    return {"ok": True, "bytes": len(payload), "status": "ok"}


def ensure_sources(db: Session) -> None:
    for item in DEFAULT_SOURCES:
        row = db.scalar(select(IntelSource).where(IntelSource.name == item["name"]))
        if row is None:
            db.add(
                IntelSource(
                    name=item["name"],
                    kind=item["kind"],
                    url=item["url"],
                    enabled=False,
                    notes=item["notes"],
                    last_status="never",
                )
            )
    db.flush()


def _mark(source: IntelSource, status: str, error: str = "", stored: int = 0) -> None:
    source.last_status = status
    source.last_error = error[:500]
    if status == "ok":
        source.last_success_at = utcnow()
        source.items_stored = (source.items_stored or 0) + stored


def _store_notice(db: Session, *, source: str, title: str, url: str, excerpt: str, mention_type: str) -> bool:
    title = redact(title)[:300]
    excerpt = redact(excerpt)[:800]
    if not title:
        return False
    external = _external_id(source, url or title, title[:120])
    if db.scalar(select(DarkWebMention).where(DarkWebMention.external_id == external)):
        return False
    brands = db.scalars(select(Brand).where(Brand.active.is_(True))).all()
    hits = match_brands(brands, f"{title}\n{excerpt}", threat=True)
    brand = hits[0].brand if hits else None
    db.add(
        DarkWebMention(
            external_id=external,
            source_type=mention_type,
            source_name=source[:200],
            title=title,
            url=url[:1000],
            excerpt=excerpt or "Public notice. No credential material is stored.",
            victim="",
            country="",
            industry=brand.sector if brand else "",
            actor_name="",
            mention_type=mention_type,
            email_domain="",
            brand_id=brand.id if brand else None,
            brand_names=[hit.brand.name for hit in hits[:5]],
            discovered_at=utcnow(),
            verified=False,
            demo=False,
        )
    )
    return True


def _rss(db: Session, source: IntelSource, mention_type: str) -> dict:
    payload = fetch_bytes(source.url, max_bytes=2_000_000, limiter=RANSOM_LIMITER)
    parsed = feedparser.parse(payload)
    stored = 0
    for entry in parsed.entries[:30]:
        title = getattr(entry, "title", "") or ""
        link = getattr(entry, "link", "") or ""
        summary = getattr(entry, "summary", "") or ""
        text = BeautifulSoup(summary, "html.parser").get_text(" ", strip=True)
        if _store_notice(db, source=source.name, title=title, url=safe_url(link), excerpt=text, mention_type=mention_type):
            stored += 1
    return {"stored": stored}


def _paste(db: Session, source: IntelSource) -> dict:
    url = (source.url or "").strip()
    if not url.lower().startswith("http"):
        return {"stored": 0, "detail": "No public mirror URL configured"}
    path = urlsplit(url).path.lower()
    if path.endswith(FILE_EXTENSIONS):
        return {"stored": 0, "detail": "File downloads are not collected"}
    payload = fetch_bytes(url, max_bytes=200_000, timeout=20, limiter=RANSOM_LIMITER, follow_redirects=False)
    text = BeautifulSoup(payload, "html.parser").get_text("\n", strip=True)
    title = text.splitlines()[0][:180] if text else source.name
    stored = 1 if _store_notice(db, source=source.name, title=title, url=safe_url(url), excerpt=text[:800], mention_type="data_leak") else 0
    return {"stored": stored}


def defang_onion(url: str) -> str:
    return (url or "").replace(".", "[.]")


def _onion_targets(source: IntelSource) -> list[str]:
    targets = []
    for line in (source.url or "").splitlines():
        item = line.strip().split()[0] if line.strip() else ""
        if item.lower().startswith("http") and ".onion" in item.lower():
            targets.append(item)
    return targets


def collect_tor_source(db: Session, source: IntelSource) -> dict:
    if not settings.tor_enabled:
        return {"stored": 0, "detail": "TOR_ENABLED is false"}
    proxy = (settings.tor_proxy_url or "").strip()
    if not proxy:
        return {"stored": 0, "detail": "TOR_PROXY_URL is empty"}
    stored = 0
    for url in _onion_targets(source)[:5]:
        path = urlsplit(url).path.lower()
        if path.endswith(FILE_EXTENSIONS):
            continue
        host = (urlsplit(url).hostname or "").lower()
        if not host.endswith(".onion"):
            continue
        payload = fetch_bytes(
            url,
            max_bytes=200_000,
            timeout=25,
            limiter=TOR_LIMITER,
            proxy=proxy,
            follow_redirects=False,
        )
        text = BeautifulSoup(payload, "html.parser").get_text("\n", strip=True)
        if _store_notice(
            db,
            source=source.name,
            title=(text.splitlines()[0] if text else "Onion listing")[:180],
            url=defang_onion(url)[:1000],
            excerpt=text[:800],
            mention_type="ransomware_claim",
        ):
            stored += 1
    return {"stored": stored}


def collect_enabled_sources(db: Session) -> dict:
    ensure_sources(db)
    sources = db.scalars(select(IntelSource).where(IntelSource.enabled.is_(True))).all()
    if not sources:
        return {"stored": 0, "skipped": 0, "received": 0, "sources": 0, "detail": "No disclosure sources are enabled"}
    results = []
    stored = 0
    for source in sources:
        try:
            if source.kind == "tor":
                outcome = collect_tor_source(db, source)
            elif source.name == "ransomware.live":
                from app.collectors.darkweb import collect_ransomware_live

                outcome = collect_ransomware_live(db)
            elif source.name == "ransomwatch":
                payload = fetch_json(source.url, max_bytes=8_000_000, limiter=RANSOM_LIMITER)
                rows = payload if isinstance(payload, list) else payload.get("posts") or payload.get("data") or []
                outcome = store_claim_rows(db, rows[:200], source_name=source.name)
            elif source.name == "paste-mirror":
                outcome = _paste(db, source)
            else:
                outcome = _rss(db, source, "advisory")
            count = int(outcome.get("stored") or 0)
            stored += count
            _mark(source, "ok", outcome.get("detail") or "", count)
            results.append({"source": source.name, **outcome})
        except Exception as exc:
            logger.info("Source %s failed: %s", source.name, exc)
            _mark(source, "error", str(exc))
            results.append({"source": source.name, "error": str(exc)[:300]})
    return {"stored": stored, "sources": len(sources), "results": results}


def source_dicts(db: Session) -> list[dict]:
    ensure_sources(db)
    rows = db.scalars(select(IntelSource).order_by(IntelSource.name)).all()
    return [
        {
            "id": row.id,
            "name": row.name,
            "kind": row.kind,
            "url": row.url,
            "enabled": row.enabled,
            "notes": row.notes,
            "last_status": row.last_status,
            "last_error": row.last_error,
            "last_success_at": row.last_success_at.isoformat() + "Z" if row.last_success_at else None,
            "items_stored": row.items_stored,
        }
        for row in rows
    ]

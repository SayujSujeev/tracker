"""Public lookalike signals: certificate transparency, phishing feeds, and app-store titles.

Every call is optional. A failure is logged and does not stop the local generator.
"""

from __future__ import annotations

import logging
from urllib.parse import quote, urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import fetch_bytes, fetch_json
from app.models import Brand, Impersonation
from app.ratelimit import LOOKALIKE_LIMITER
from app.timeutil import utcnow
from app.typosquat import classify_domain

logger = logging.getLogger(__name__)

MARKETS = ("ae", "sa", "kw", "bh", "qa", "om", "eg")
FEED_URLS = (
    ("https://urlhaus.abuse.ch/downloads/text/", "urlhaus"),
    ("https://openphish.com/feed.txt", "openphish"),
)


def _save(db: Session, *, brand: Brand, value: str, kind: str, classification: str, confidence: float, reason: str, source: str, country: str = "", resolves: bool | None = None) -> str:
    value = value.strip()[:300]
    if not value:
        return "skipped"
    official = {item.lower() for item in (brand.official_domains or [])}
    if value.lower() in official:
        classification, confidence, reason = "legitimate", 1.0, "Matches an allowlisted company domain."
    row = db.scalar(select(Impersonation).where(Impersonation.value == value))
    now = utcnow()
    if row is None:
        db.add(
            Impersonation(
                kind=kind,
                value=value,
                brand_id=brand.id,
                classification=classification,
                confidence=confidence,
                reason=reason[:800],
                resolves=resolves,
                country=country[:80],
                first_seen=now,
                last_seen=now,
                source=source[:80],
                demo=False,
            )
        )
        return "created"
    row.last_seen = now
    row.classification = classification
    row.confidence = confidence
    row.reason = reason[:800]
    row.country = country or row.country
    row.source = source[:80]
    if not row.brand_id:
        row.brand_id = brand.id
    return "updated"


def _brand_domains(brand: Brand) -> list[str]:
    return [item.lower().removeprefix("www.") for item in (brand.official_domains or [])]


def check_certificate_transparency(db: Session, brand: Brand) -> int:
    domains = _brand_domains(brand)
    if not domains:
        return 0
    label = domains[0].split(".")[0]
    if len(label) < 4:
        return 0
    try:
        payload = fetch_json(
            "https://crt.sh/?" + urlencode({"q": "%." + domains[0], "output": "json"}),
            max_bytes=1_000_000,
            timeout=20,
            limiter=LOOKALIKE_LIMITER,
        )
    except Exception as exc:
        logger.info("Certificate transparency lookup failed for %s: %s", brand.name, type(exc).__name__)
        return 0
    if not isinstance(payload, list):
        return 0
    saved = 0
    seen = set()
    for item in payload[:40]:
        name = str(item.get("name_value") or "").split("\n")[0].lower().lstrip("*.")
        if not name or name in seen or name in domains:
            continue
        seen.add(name)
        if label not in name.replace(".", ""):
            continue
        result = classify_domain(name, brand_name=brand.name, official_domains=domains)
        _save(
            db,
            brand=brand,
            value=name,
            kind="domain",
            classification=result.classification,
            confidence=result.confidence,
            reason=result.reason + " Seen in certificate transparency.",
            source="crt.sh",
        )
        saved += 1
        if saved >= 10:
            break
    return saved


def check_phishing_feeds(db: Session, brands: list[Brand]) -> int:
    saved = 0
    blobs = []
    for url, source in FEED_URLS:
        try:
            raw = fetch_bytes(url, max_bytes=1_500_000, timeout=20, limiter=LOOKALIKE_LIMITER)
        except Exception as exc:
            logger.info("Phishing feed %s unavailable: %s", source, type(exc).__name__)
            continue
        blobs.append((source, raw.decode("utf-8", errors="replace").lower()))
    if not blobs:
        return 0
    for brand in brands:
        domains = _brand_domains(brand)
        label = (domains[0].split(".")[0] if domains else "").lower()
        if len(label) < 4:
            continue
        for source, text in blobs:
            if label not in text:
                continue
            for line in text.splitlines():
                if label not in line or line.startswith("#"):
                    continue
                host = line.strip().split(",")[0]
                host = host.replace("http://", "").replace("https://", "").split("/")[0]
                if not host or label not in host:
                    continue
                result = classify_domain(host, brand_name=brand.name, official_domains=domains, reputation={"malicious": 5})
                _save(
                    db,
                    brand=brand,
                    value=host,
                    kind="domain",
                    classification="malicious" if result.classification != "legitimate" else "legitimate",
                    confidence=max(result.confidence, 0.9),
                    reason=f"Listed by the public {source} feed. {result.reason}",
                    source=source,
                )
                saved += 1
                break
    return saved


def check_app_stores(db: Session, brand: Brand) -> int:
    saved = 0
    for market in MARKETS[:3]:
        try:
            payload = fetch_json(
                f"https://itunes.apple.com/search?term={quote(brand.name)}&country={market}&entity=software&limit=5",
                max_bytes=500_000,
                timeout=15,
                limiter=LOOKALIKE_LIMITER,
            )
        except Exception as exc:
            logger.info("App store lookup failed for %s/%s: %s", brand.name, market, type(exc).__name__)
            return saved
        for item in (payload.get("results") or [])[:5]:
            title = str(item.get("trackName") or "").strip()
            seller = str(item.get("sellerName") or "")
            if not title or brand.name.casefold() not in title.casefold():
                continue
            official = brand.name.casefold() in seller.casefold()
            _save(
                db,
                brand=brand,
                value=f"{title} [{market}]",
                kind="mobile_app",
                classification="legitimate" if official else "suspicious",
                confidence=0.8 if official else 0.5,
                reason="Official store title." if official else "App-store title resembles the brand. Confirm the seller before any action.",
                source="itunes",
                country=market.upper(),
            )
            saved += 1
    return saved


def enrich_lookalikes(db: Session, *, brand_limit: int = 5) -> dict:
    if not settings.lookalike_live_checks:
        return {"status": "skipped", "reason": "LOOKALIKE_LIVE_CHECKS is false"}
    brands = db.scalars(select(Brand).where(Brand.active.is_(True)).limit(brand_limit)).all()
    created = 0
    for brand in brands:
        created += check_certificate_transparency(db, brand)
        created += check_app_stores(db, brand)
    created += check_phishing_feeds(db, brands)
    return {"signals": created, "brands": len(brands)}

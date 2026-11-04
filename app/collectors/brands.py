"""Discover brand names from Alshaya's public pages and register them for monitoring."""

from __future__ import annotations

import logging
import re

from bs4 import BeautifulSoup
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import fetch_bytes
from app.models import Brand

logger = logging.getLogger(__name__)

STOP = {
    "home",
    "about",
    "brands",
    "brand",
    "contact",
    "careers",
    "news",
    "search",
    "menu",
    "login",
    "english",
    "arabic",
    "privacy",
    "cookies",
}


def slugify(name: str) -> str:
    text = name.lower().replace("&", " and ")
    text = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return text[:80] or "brand"


def _names_from_html(html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    found: list[str] = []
    for anchor in soup.find_all("a"):
        text = anchor.get_text(" ", strip=True)
        href = (anchor.get("href") or "").lower()
        if text and 2 <= len(text) <= 60 and text.casefold() not in STOP:
            if "brand" in href or text[:1].isupper():
                found.append(text)
        slug = href.rstrip("/").split("/")[-1]
        if slug and re.fullmatch(r"[a-z0-9-]{3,40}", slug) and slug not in STOP:
            pretty = slug.replace("-", " ").title().replace(" S ", "'s ")
            found.append(pretty)
    return found


def discover_brands(db: Session) -> dict:
    added = []
    errors = []
    existing = {brand.name.casefold(): brand for brand in db.scalars(select(Brand)).all()}
    slugs = {brand.slug for brand in existing.values()}
    for url in [item.strip() for item in settings.brand_page_urls.split(",") if item.strip()]:
        try:
            html = fetch_bytes(url, max_bytes=2_000_000).decode("utf-8", errors="replace")
        except Exception as exc:
            logger.warning("Brand page %s failed: %s", url, exc)
            errors.append({"url": url, "error": str(exc)[:300]})
            continue
        for name in _names_from_html(html):
            if name.casefold() in existing or name.casefold() in STOP:
                continue
            slug = slugify(name)
            if slug in slugs or len(slug) < 3:
                continue
            brand = Brand(
                name=name[:160],
                slug=slug,
                sector="retail",
                official_domains=[],
                keywords=[name] if len(name) >= 5 else [],
                email_domains=[],
                active=True,
                discovered=True,
                notes=f"Discovered from {url}. Review keywords and the official domain before relying on this brand.",
            )
            db.add(brand)
            existing[name.casefold()] = brand
            slugs.add(slug)
            added.append(name)
    return {"added": added, "errors": errors}

"""Analyst Excel reports built from article text. Passwords are never returned."""

from __future__ import annotations

import base64
import io
import logging
import re
from urllib.parse import urlsplit

from bs4 import BeautifulSoup
from openpyxl import Workbook
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.enrichment import enrich_ioc
from app.extractor import extract_iocs, is_global_ip
from app.http import fetch_bytes
from app.models import Application, ApplicationArticle, ApplicationCve, Article, CVE, IOC
from app.redact import redact
from app.reference import MALWARE_FAMILIES, actor_names
from app.timeutil import iso, utcnow

logger = logging.getLogger(__name__)

URL_RE = re.compile(r"https?://[^\s<>'\"\)]+", re.I)
ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
VENDOR_SITES = {
    "microsoft.com",
    "google.com",
    "oracle.com",
    "connectwise.com",
    "cisa.gov",
    "nist.gov",
    "virustotal.com",
    "abuse.ch",
}
BENIGN_SUFFIXES = (".gov",)


def _drop_non_global(text: str) -> str:
    def replace(match: re.Match) -> str:
        value = match.group(0)
        return value if is_global_ip(value) else " "

    return re.sub(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        replace,
        text or "",
    )


def defang(value: str) -> str:
    text = value or ""
    text = re.sub(r"(?i)\bhttps://", "hxxps://", text)
    text = re.sub(r"(?i)\bhttp://", "hxxp://", text)
    return text.replace(".", "[.]")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except Exception:
        return ""


def _denied(host: str, extra: set[str]) -> bool:
    host = host.lower().removeprefix("www.")
    if host in extra or host in VENDOR_SITES:
        return True
    return any(host == item or host.endswith("." + item) for item in extra | VENDOR_SITES)


def fetch_article_text(url: str, db: Session) -> tuple[str | None, str]:
    try:
        payload = fetch_bytes(url, max_bytes=settings.article_fetch_max_bytes, timeout=20, follow_redirects=True)
        text = BeautifulSoup(payload, "html.parser").get_text("\n", strip=True)
        if text.strip():
            return text, "fetched"
    except Exception as exc:
        logger.info("Article fetch failed for %s: %s", _host(url) or "source", type(exc).__name__)
    stored = db.scalar(select(Article).where(Article.url == url))
    if stored and (stored.content or stored.summary):
        return stored.content or stored.summary, "stored"
    return None, "missing"


def _one_hop(html_or_text: str, deny: set[str]) -> str:
    links = URL_RE.findall(html_or_text or "")
    for link in links[:8]:
        host = _host(link)
        if not host or _denied(host, deny):
            continue
        if not re.search(r"(?i)(advisory|ioc|report|indicator)", link):
            continue
        try:
            payload = fetch_bytes(link, max_bytes=settings.article_fetch_max_bytes, timeout=20)
        except Exception:
            continue
        text = BeautifulSoup(payload, "html.parser").get_text("\n", strip=True)
        if text.strip():
            return text
    return ""


def _context(text: str, value: str) -> str:
    folded = text.casefold()
    probe = value.casefold().replace("[.]", ".")
    index = folded.find(probe[:40])
    if index < 0:
        return ""
    start = max(0, index - 80)
    return redact(text[start : index + 120])[:240]


def _applications_for(db: Session, text: str, cve_ids: list[str]) -> list[Application]:
    found: dict[int, Application] = {}
    for cve_id in cve_ids:
        rows = db.scalars(select(Application).join(ApplicationCve, ApplicationCve.application_id == Application.id).where(ApplicationCve.cve_id == cve_id)).all()
        for app in rows:
            found[app.id] = app
    for app in db.scalars(select(Application).where(Application.tier == "monitored", Application.active.is_(True))).all():
        if app.name and re.search(rf"(?i)(?<![a-z0-9]){re.escape(app.name)}(?![a-z0-9])", text):
            found[app.id] = app
    return sorted(found.values(), key=lambda app: app.total_endpoints, reverse=True)


def build_report(db: Session, articles: list[dict]) -> dict:
    """`articles` items are {title, url, text, published}. Returns workbook bytes and a short summary."""
    from app.queries import list_phishing

    summary_rows = []
    ioc_rows = []
    cve_rows = []
    actor_rows = []
    seen_iocs: set[tuple[str, str]] = set()
    brands = []
    for article in articles:
        url = article.get("url") or ""
        raw = _drop_non_global(redact(article.get("text") or ""))
        deny = {_host(url)} if _host(url) else set()
        hop = _one_hop(raw, deny)
        text = raw if not hop else raw + "\n" + redact(hop)
        indicators = extract_iocs(text, deny_hosts=deny | VENDOR_SITES, malware=MALWARE_FAMILIES, actors=actor_names())
        kept = []
        for indicator in indicators:
            if indicator.ioc_type in {"ipv4", "ipv6"} and not is_global_ip(indicator.normalized):
                continue
            host = ""
            if indicator.ioc_type == "domain":
                host = indicator.normalized
            elif indicator.ioc_type == "url":
                host = _host(indicator.normalized)
            elif indicator.ioc_type == "email":
                host = indicator.normalized.split("@")[-1]
            if host and _denied(host, deny):
                continue
            identity = (indicator.ioc_type, indicator.normalized)
            if identity in seen_iocs:
                continue
            seen_iocs.add(identity)
            kept.append(indicator)
        cves = [item.normalized.upper() for item in kept if item.ioc_type == "cve"]
        actors = [item.value for item in kept if item.ioc_type == "threat_actor"]
        malware = [item.value for item in kept if item.ioc_type == "malware_family"]
        techniques = ATTACK_RE.findall(text)
        apps = _applications_for(db, text, cves)
        app_bits = [f"{app.name} ({app.total_endpoints} endpoints)" for app in apps[:12]]
        published = article.get("published") or iso(utcnow())
        summary_rows.append(
            {
                "title": article.get("title") or url,
                "url": url,
                "date": published,
                "actors": ", ".join(actors),
                "malware": ", ".join(malware),
                "cves": ", ".join(cves),
                "attack": ", ".join(dict.fromkeys(techniques)),
                "applications": "; ".join(app_bits),
                "summary": _analyst_summary(text, cves, actors, malware, app_bits),
            }
        )
        for indicator in kept:
            reputation, score, source_name, source_link = _reputation(db, indicator)
            ioc_rows.append(
                [
                    indicator.ioc_type,
                    defang(indicator.value),
                    reputation,
                    score,
                    source_name,
                    source_link,
                    iso(utcnow()),
                    70 if reputation not in {"not_configured", "unknown"} else 40,
                    _context(text, indicator.value),
                ]
            )
        for cve_id in cves:
            row = db.scalar(select(CVE).where(CVE.cve_id == cve_id))
            products = []
            if row:
                products = list(row.products or [])
            products.extend(app.name for app in apps)
            cve_rows.append(
                [
                    cve_id,
                    row.cvss if row else "",
                    bool(row.kev) if row else "",
                    ", ".join(dict.fromkeys(products))[:500],
                    (row.mitigation if row else "") or "Apply the vendor's fixed version and follow the official advisory.",
                    f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                ]
            )
        for actor in actors:
            actor_rows.append([actor, ", ".join(dict.fromkeys(techniques)), ", ".join(malware)])
        for app in apps:
            if db.scalar(select(Article).where(Article.url == url)):
                stored = db.scalar(select(Article).where(Article.url == url))
                if stored and db.scalar(
                    select(ApplicationArticle).where(
                        ApplicationArticle.application_id == app.id,
                        ApplicationArticle.article_id == stored.id,
                    )
                ) is None:
                    db.add(ApplicationArticle(application_id=app.id, article_id=stored.id))
    book = Workbook()
    summary = book.active
    summary.title = "Summary"
    summary.append(["title", "url", "date", "actors", "malware", "cves", "attack", "affected_applications", "analyst_summary"])
    for row in summary_rows:
        summary.append(list(row.values()))
    iocs = book.create_sheet("IOCs")
    iocs.append(["type", "defanged_value", "reputation", "score", "source", "source_link", "first_seen", "confidence", "context"])
    for row in ioc_rows:
        iocs.append(row)
    cve_sheet = book.create_sheet("CVEs")
    cve_sheet.append(["id", "cvss", "kev", "affected_products", "mitigation", "link"])
    for row in cve_rows:
        cve_sheet.append(row)
    phish = book.create_sheet("Phishing")
    phish.append(["value", "brand", "classification", "confidence", "reason", "country"])
    try:
        from app.queries import SearchFilters

        for item in list_phishing(db, SearchFilters(page_size=100))["items"]:
            if item["classification"] == "legitimate":
                continue
            phish.append([defang(item["value"]), item["brand"], item["classification"], item["confidence"], item["reason"], item.get("country", "")])
    except Exception:
        logger.info("Phishing sheet skipped")
    actors_sheet = book.create_sheet("Actors")
    actors_sheet.append(["actor", "attack", "malware"])
    for row in actor_rows:
        actors_sheet.append(row)
    buffer = io.BytesIO()
    book.save(buffer)
    payload = buffer.getvalue()
    joined = " ".join(row["summary"] for row in summary_rows)
    return {
        "filename": "analyst_report.xlsx",
        "content": payload,
        "excel_base64": base64.b64encode(payload).decode("ascii"),
        "summary": joined[:1200],
        "ioc_count": len(ioc_rows),
        "cve_count": len(cve_rows),
        "articles": len(summary_rows),
    }


def _analyst_summary(text: str, cves: list[str], actors: list[str], malware: list[str], apps: list[str]) -> str:
    bits = []
    if cves:
        bits.append("CVEs: " + ", ".join(cves[:8]))
    if actors:
        bits.append("Actors: " + ", ".join(actors[:6]))
    if malware:
        bits.append("Malware: " + ", ".join(malware[:6]))
    if apps:
        bits.append("Inventory overlap: " + "; ".join(apps[:6]))
    if not bits:
        bits.append("No inventory overlap or named CVE was identified in the supplied text.")
    bits.append("Indicators are defanged. Review them before any enforcement action.")
    summary = redact(" ".join(bits))
    return summary[:800]


def _reputation(db: Session, indicator) -> tuple[str, str, str, str]:
    if indicator.ioc_type in {"ipv4", "ipv6"} and not is_global_ip(indicator.normalized):
        return "not_sent", "", "", ""
    existing = db.scalar(select(IOC).where(IOC.ioc_type == indicator.ioc_type, IOC.normalized == indicator.normalized))
    if existing is None or existing.demo:
        return "not_configured", "", "unconfigured", ""
    try:
        result = enrich_ioc(db, existing)
    except Exception:
        return "error", "", "enrichment", ""
    if result.get("status") == "unconfigured":
        return "not_configured", "", "unconfigured", ""
    providers = result.get("providers") or {}
    for name, payload in providers.items():
        if not isinstance(payload, dict) or payload.get("error"):
            if isinstance(payload, dict) and payload.get("rejected"):
                return "rejected", "", name, ""
            continue
        score = payload.get("malicious", payload.get("confidence", payload.get("pulses", "")))
        link = payload.get("link") or ""
        return name, str(score), name, link
    return "unknown", "", "", ""


def reports_from_urls(db: Session, urls: list[str], pasted: str = "") -> dict:
    articles = []
    missing = []
    for url in urls:
        text, origin = fetch_article_text(url, db)
        if text is None:
            missing.append(url)
            continue
        title = ""
        stored = db.scalar(select(Article).where(Article.url == url))
        if stored:
            title = stored.title
            published = iso(stored.published_at)
        else:
            published = iso(utcnow())
        articles.append({"title": title or url, "url": url, "text": text, "published": published, "origin": origin})
    if pasted.strip():
        articles.append({"title": "Pasted article", "url": "", "text": pasted, "published": iso(utcnow()), "origin": "pasted"})
    if not articles:
        return {
            "missing": missing,
            "answer": "I could not fetch those articles or find stored RSS text. Paste the article text and I will build the report from that.",
        }
    report = build_report(db, articles)
    note = ""
    if missing:
        note = " Some URLs could not be fetched. Paste that text if you want them included."
    return {"missing": missing, "report": report, "answer": report["summary"] + note}

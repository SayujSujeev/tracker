"""Match monitored applications to CVEs, articles, and indicators already in the database."""

from __future__ import annotations

import logging
import math
import re
from datetime import timedelta
from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cache import cache
from app.config import settings
from app.http import UpstreamError, fetch_json
from app.inventory import find_application, load_must_watch, word_hit
from app.models import (
    Application,
    ApplicationAlias,
    ApplicationArticle,
    ApplicationCve,
    ApplicationIoc,
    Article,
    CVE,
    CollectionCursor,
    CveMention,
    IOC,
    IOCSighting,
)
from app.provider_status import log_skip, note_exception, record
from app.ratelimit import nvd_limiter
from app.risk import band
from app.timeutil import utcnow

logger = logging.getLogger(__name__)

NVD_CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
NVD_CVE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE_CONFIDENCE = 68
ALIAS_CONFIDENCE = 52
KEYWORD_CONFIDENCE = 38
PRIORITY_TERMS = ("Java", "ScreenConnect", "ConnectWise", "TeamViewer", "AnyDesk", "Chrome", "7-Zip", "WinRAR", "Citrix", "Veeam")


def application_risk(
    *,
    cvss: float,
    kev: bool,
    news_exploitation: bool,
    endpoints: int,
    criticality: int,
) -> dict:
    factors = []
    cvss_points = min(35, int(round((cvss or 0) * 3.5)))
    factors.append({"name": "cvss", "points": cvss_points, "detail": "Highest matched CVSS, capped at 35"})
    kev_points = 25 if kev else 0
    factors.append({"name": "kev", "points": kev_points, "detail": "CISA Known Exploited Vulnerabilities flag"})
    news_points = 15 if news_exploitation else 0
    factors.append({"name": "news", "points": news_points, "detail": "Collected reporting describes exploitation"})
    exposure = min(30, int(math.log10(endpoints) * 8)) if endpoints > 1 else 0
    factors.append({"name": "exposure", "points": exposure, "detail": f"{endpoints} endpoints in the inventory"})
    crit_points = min(10, max(0, criticality) * 2)
    factors.append({"name": "criticality", "points": crit_points, "detail": f"Inventory criticality {criticality}"})
    score = min(100, cvss_points + kev_points + news_points + exposure + crit_points)
    return {"score": score, "level": band(score), "factors": factors}


def _cursor(db: Session, name: str) -> CollectionCursor:
    row = db.scalar(select(CollectionCursor).where(CollectionCursor.name == name))
    if row is None:
        row = CollectionCursor(name=name, value="", updated_at=utcnow())
        db.add(row)
        db.flush()
    return row


def _nvd_headers() -> dict:
    if settings.nvd_api_key.strip():
        return {"apiKey": settings.nvd_api_key.strip()}
    log_skip("nvd")
    return {}


def lookup_cpe(vendor: str, product: str) -> tuple[str, str] | None:
    key = f"cpe:{vendor.casefold()}:{product.casefold()}"
    cached = cache.get_json(key)
    if isinstance(cached, dict) and "vendor" in cached:
        if not cached.get("vendor"):
            return None
        return cached["vendor"], cached["product"]
    query = " ".join(part for part in (vendor if vendor != "unknown" else "", product) if part)
    if len(query) < 3:
        return None
    try:
        payload = fetch_json(
            f"{NVD_CPE}?{urlencode({'keywordSearch': query, 'resultsPerPage': 20})}",
            headers=_nvd_headers(),
            limiter=nvd_limiter(),
            max_bytes=2_000_000,
        )
    except Exception as exc:
        logger.info("CPE lookup skipped for %s: %s", product, exc)
        return None
    best = None
    for item in payload.get("products") or []:
        cpe = ((item.get("cpe") or {}).get("cpeName")) or ""
        parts = cpe.split(":")
        if len(parts) < 5 or parts[2] not in {"a", "o"}:
            continue
        cpe_vendor, cpe_product = parts[3], parts[4].replace("_", " ")
        if word_hit(product, cpe_product) or word_hit(cpe_product, product):
            best = (cpe_vendor, cpe_product)
            break
    cache.set_json(key, {"vendor": best[0], "product": best[1]} if best else {"vendor": "", "product": ""}, 7 * 24 * 3600)
    return best


def _store_cve_from_nvd(db: Session, item: dict) -> None:
    from app.collectors.vulns import upsert_cve, _cvss, _products

    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return
    descriptions = cve.get("descriptions") or []
    english = next((row.get("value") for row in descriptions if row.get("lang") == "en"), "")
    if not _relevant_text(english, cve):
        return
    vendors, products = _products(cve.get("configurations") or [])
    score, severity = _cvss(cve.get("metrics") or {})
    references = [ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")][:8]
    upsert_cve(
        db,
        cve_id,
        title=cve_id,
        description=(english or "")[:4000],
        cvss=score,
        severity=severity,
        vendors=vendors,
        products=products,
        source="nvd",
    )


def _relevant_text(description: str, cve: dict) -> bool:
    blob = description or ""
    products = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                products.append(match.get("criteria") or "")
    blob = blob + " " + " ".join(products)
    if re.search(r"(?i)javascript", blob) and not re.search(r"(?i)(?<![a-z])java(?!script)", blob):
        return False
    return True


def fetch_priority_cves(db: Session, *, limit: int = 8) -> dict:
    if not settings.nvd_api_key.strip():
        log_skip("nvd")
    stored = 0
    errors = []
    for term in PRIORITY_TERMS[:limit]:
        try:
            payload = fetch_json(
                f"{NVD_CVE}?{urlencode({'keywordSearch': term, 'resultsPerPage': 20})}",
                headers=_nvd_headers(),
                limiter=nvd_limiter(),
                max_bytes=4_000_000,
            )
            for item in payload.get("vulnerabilities") or []:
                before = stored
                _store_cve_from_nvd(db, item)
                stored = before + 1
        except UpstreamError as exc:
            note_exception(db, "nvd", exc)
            errors.append({"term": term, "error": str(exc)})
            if exc.status in {401, 403}:
                break
        except Exception as exc:
            errors.append({"term": term, "error": str(exc)[:200]})
            logger.info("NVD keyword lookup failed for %s", term)
    if stored and not errors:
        record(db, "nvd", status="ok", success=True, detail="" if settings.nvd_api_key.strip() else "Completed without an API key")
    return {"stored_attempts": stored, "errors": errors}


def _labels(db: Session, app: Application) -> list[tuple[str, str]]:
    labels = [(app.name, "keyword")]
    if app.cpe_product:
        labels.append((app.cpe_product.replace("_", " "), "cpe"))
    for alias in db.scalars(select(ApplicationAlias).where(ApplicationAlias.application_id == app.id)).all():
        if alias.alias.casefold() != app.name.casefold():
            labels.append((alias.alias, "alias"))
    # Prefer the most specific label first so a short token does not hide a phrase.
    return sorted(labels, key=lambda item: len(item[0]), reverse=True)


def _cve_blob(cve: CVE) -> str:
    return " ".join(
        [
            cve.cve_id or "",
            cve.title or "",
            cve.description or "",
            " ".join(cve.vendors or []),
            " ".join(cve.products or []),
        ]
    )


def _match_cve(app: Application, cve: CVE, labels: list[tuple[str, str]]) -> tuple[str, int] | None:
    blob = _cve_blob(cve)
    if app.cpe_vendor and app.cpe_product:
        vendor_hit = word_hit(blob, app.cpe_vendor.replace("_", " ")) or app.cpe_vendor.casefold() in blob.casefold()
        product_hit = word_hit(blob, app.cpe_product.replace("_", " "))
        if vendor_hit and product_hit:
            return "cpe", CPE_CONFIDENCE
    matched = None
    for label, kind in labels:
        if len(label) < 3 or not word_hit(blob, label):
            continue
        confidence = ALIAS_CONFIDENCE if kind == "alias" else KEYWORD_CONFIDENCE
        if kind == "cpe":
            confidence = CPE_CONFIDENCE
        if matched is None or confidence > matched[1]:
            matched = (kind if kind != "keyword" else "keyword", confidence)
    return matched


def _news_exploitation(db: Session, app: Application) -> bool:
    rows = db.scalars(
        select(Article)
        .join(ApplicationArticle, ApplicationArticle.article_id == Article.id)
        .where(ApplicationArticle.application_id == app.id)
    ).all()
    for article in rows:
        if re.search(r"(?i)\b(exploit|exploited|ransomware|in the wild)\b", f"{article.title} {article.summary}"):
            return True
    return False


def _refresh_score(db: Session, app: Application) -> None:
    matches = db.scalars(select(ApplicationCve).where(ApplicationCve.application_id == app.id)).all()
    top_cvss = max((row.cvss or 0 for row in matches), default=0)
    kev = any(row.is_kev for row in matches)
    explained = application_risk(
        cvss=top_cvss,
        kev=kev,
        news_exploitation=_news_exploitation(db, app),
        endpoints=app.total_endpoints or 0,
        criticality=app.criticality or 1,
    )
    app.risk_score = explained["score"]
    app.risk_level = explained["level"]
    app.explanation = explained["factors"]


def match_application(db: Session, app: Application, cves: list[CVE] | None = None) -> dict:
    db.flush()
    if app is None or app.muted or app.tier == "ignored" or not app.active:
        return {"application": getattr(app, "name", ""), "matched": 0, "skipped": True}
    labels = _labels(db, app)
    matched = 0
    catalog = cves if cves is not None else db.scalars(select(CVE)).all()
    for cve in catalog:
        found = _match_cve(app, cve, labels)
        if not found:
            continue
        kind, confidence = found
        row = db.scalar(select(ApplicationCve).where(ApplicationCve.application_id == app.id, ApplicationCve.cve_id == cve.cve_id))
        if row is None:
            row = ApplicationCve(application_id=app.id, cve_id=cve.cve_id, first_seen=utcnow())
            db.add(row)
        row.match_type = kind
        row.confidence = confidence
        row.cvss = cve.cvss or 0
        row.is_kev = bool(cve.kev)
        row.version_unverified = True
        matched += 1
    _link_existing_articles(db, app, labels)
    _refresh_score(db, app)
    db.flush()
    return {"application": app.name, "matched": matched, "tier": app.tier}


def _link_existing_articles(db: Session, app: Application, labels: list[tuple[str, str]]) -> None:
    cve_ids = set(db.scalars(select(ApplicationCve.cve_id).where(ApplicationCve.application_id == app.id)).all())
    articles = db.scalars(select(Article)).all()
    for article in articles:
        text = f"{article.title}\n{article.summary}\n{article.content}"
        mentioned = any(word_hit(text, label) for label, _kind in labels if len(label) >= 3)
        if not mentioned and cve_ids:
            mentioned = any(cve_id in text for cve_id in cve_ids)
        if not mentioned:
            continue
        if db.scalar(
            select(ApplicationArticle).where(
                ApplicationArticle.application_id == app.id,
                ApplicationArticle.article_id == article.id,
            )
        ) is None:
            db.add(ApplicationArticle(application_id=app.id, article_id=article.id))
        for sighting in db.scalars(select(IOCSighting).where(IOCSighting.article_id == article.id)).all():
            if db.scalar(
                select(ApplicationIoc).where(ApplicationIoc.application_id == app.id, ApplicationIoc.ioc_id == sighting.ioc_id)
            ) is None:
                cve_id = ""
                ioc = db.get(IOC, sighting.ioc_id)
                if ioc and ioc.ioc_type == "cve":
                    cve_id = ioc.normalized
                db.add(ApplicationIoc(application_id=app.id, ioc_id=sighting.ioc_id, cve_id=cve_id))
        for mention in db.scalars(select(CveMention).where(CveMention.article_id == article.id)).all():
            if mention.cve_id not in cve_ids and word_hit(text, app.name):
                cve = db.scalar(select(CVE).where(CVE.cve_id == mention.cve_id))
                if cve is None:
                    continue
                found = _match_cve(app, cve, labels)
                if not found and mention.cve_id in text and any(word_hit(text, label) for label, _kind in labels):
                    found = ("alias", ALIAS_CONFIDENCE)
                if not found:
                    continue
                kind, confidence = found
                if db.scalar(select(ApplicationCve).where(ApplicationCve.application_id == app.id, ApplicationCve.cve_id == cve.cve_id)) is None:
                    db.add(
                        ApplicationCve(
                            application_id=app.id,
                            cve_id=cve.cve_id,
                            match_type=kind,
                            confidence=confidence,
                            cvss=cve.cvss or 0,
                            is_kev=bool(cve.kev),
                            version_unverified=True,
                            first_seen=utcnow(),
                        )
                    )


def link_article(db: Session, article: Article) -> None:
    text = f"{article.title}\n{article.summary}\n{article.content}"
    apps = db.scalars(
        select(Application).where(Application.active.is_(True), Application.tier == "monitored", Application.muted.is_(False))
    ).all()
    for app in apps:
        labels = _labels(db, app)
        if not any(word_hit(text, label) for label, _kind in labels if len(label) >= 3):
            cve_ids = db.scalars(select(ApplicationCve.cve_id).where(ApplicationCve.application_id == app.id)).all()
            if not any(cve_id in text for cve_id in cve_ids):
                continue
        if db.scalar(
            select(ApplicationArticle).where(ApplicationArticle.application_id == app.id, ApplicationArticle.article_id == article.id)
        ) is None:
            db.add(ApplicationArticle(application_id=app.id, article_id=article.id))


def map_cpes(db: Session, *, limit: int | None = None) -> dict:
    cap = settings.inventory_cpe_lookup_limit if limit is None else limit
    rows = db.scalars(
        select(Application)
        .where(Application.tier == "monitored", Application.cpe_product == "", Application.active.is_(True))
        .order_by(Application.total_endpoints.desc())
        .limit(cap)
    ).all()
    mapped = 0
    for app in rows:
        found = lookup_cpe(app.vendor, app.name)
        if not found:
            continue
        app.cpe_vendor, app.cpe_product = found[0][:200], found[1][:200]
        mapped += 1
    if mapped:
        record(db, "nvd", status="ok", success=True, detail="" if settings.nvd_api_key.strip() else "Completed without an API key")
    return {"checked": len(rows), "mapped": mapped}


def match_due(db: Session, *, live_cve: bool = False, include_low_priority: bool = True) -> dict:
    """Monitored applications every cycle. Low priority at most once a day. Ignored never.

    The inventory CLI passes include_low_priority=False. A first import is tens of
    thousands of products, and that daily pass stays on the scheduler.
    """
    if live_cve:
        fetch_priority_cves(db)
        db.flush()
    monitored = db.scalars(select(Application).where(Application.tier == "monitored", Application.active.is_(True), Application.muted.is_(False))).all()
    run_low = False
    if include_low_priority:
        low_cursor = _cursor(db, "application_low_priority")
        previous = low_cursor.updated_at
        run_low = not low_cursor.value or previous <= utcnow() - timedelta(hours=24)
    targets = list(monitored)
    if run_low:
        targets.extend(
            db.scalars(
                select(Application).where(Application.tier == "low_priority", Application.active.is_(True), Application.muted.is_(False))
            ).all()
        )
        low_cursor.value = utcnow().isoformat()
        low_cursor.updated_at = utcnow()
    catalog = list(db.scalars(select(CVE)).all())
    results = [match_application(db, app, catalog) for app in targets]
    return {
        "applications": len(results),
        "monitored": len(monitored),
        "low_priority": run_low,
        "matches": sum(item["matched"] for item in results),
        "ignored": "never",
    }


def explain(db: Session, app: Application) -> dict:
    _refresh_score(db, app)
    return {"score": app.risk_score, "level": app.risk_level, "factors": app.explanation or [], "version_unverified": True}


def must_watch_aliases() -> list[str]:
    names = []
    for rule in load_must_watch():
        names.extend(rule["names"])
    return names

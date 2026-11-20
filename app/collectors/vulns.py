"""NVD API 2.0 and the official CISA KEV catalog. No exploit detail is stored."""

from __future__ import annotations

import logging
from datetime import timedelta
from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import UpstreamError, fetch_json
from app.models import CVE, CollectionCursor
from app.provider_status import log_skip, note_exception, record
from app.ratelimit import nvd_limiter
from app.reference import WATCHED_VENDORS
from app.risk import score_cve
from app.tagging import cve_industries
from app.timeutil import parse_iso, utcnow

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SAFE_MITIGATION = "Apply the vendor's fixed version and follow the official advisory."


def _apply_score(row: CVE) -> None:
    result = score_cve(
        cvss=row.cvss or 0,
        kev=bool(row.kev),
        ransomware=bool(row.ransomware_use),
        exploited=bool(row.exploited),
    )
    row.risk_score = result.score
    row.risk_level = result.level
    row.explanation = result.as_dict()["factors"]


def upsert_cve(db: Session, cve_id: str, **fields) -> CVE:
    row = db.scalar(select(CVE).where(CVE.cve_id == cve_id))
    if row is None:
        row = next((pending for pending in db.new if isinstance(pending, CVE) and pending.cve_id == cve_id), None)
    if row is None:
        row = CVE(cve_id=cve_id, mitigation=SAFE_MITIGATION)
        db.add(row)
    for key, value in fields.items():
        if value is None:
            continue
        setattr(row, key, value)
    if not row.mitigation:
        row.mitigation = SAFE_MITIGATION
    text = " ".join(
        [
            row.title or "",
            row.description or "",
            " ".join(row.vendors or []),
            " ".join(row.products or []),
        ]
    )
    row.industries = cve_industries(text)
    blob = text.casefold()
    row.watched = any(vendor in blob for vendor in WATCHED_VENDORS)
    _apply_score(row)
    return row


def _cvss(metrics: dict) -> tuple[float, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        values = metrics.get(key) or []
        if not values:
            continue
        data = values[0].get("cvssData") or {}
        score = float(data.get("baseScore") or 0)
        severity = str(data.get("baseSeverity") or values[0].get("baseSeverity") or "")
        return score, severity.upper()
    return 0.0, ""


def _products(configurations: list) -> tuple[list[str], list[str]]:
    vendors: set[str] = set()
    products: set[str] = set()

    def walk(node: dict) -> None:
        for match in node.get("cpeMatch") or []:
            criteria = match.get("criteria") or ""
            parts = criteria.split(":")
            if len(parts) > 4:
                vendors.add(parts[3].replace("_", " "))
                products.add(parts[4].replace("_", " "))
        for child in node.get("children") or []:
            walk(child)

    for config in configurations or []:
        for node in config.get("nodes") or []:
            walk(node)
    return sorted(vendors), sorted(products)


def _cursor(db: Session, name: str) -> CollectionCursor:
    row = db.scalar(select(CollectionCursor).where(CollectionCursor.name == name))
    if row is None:
        row = CollectionCursor(name=name, value="", updated_at=utcnow())
        db.add(row)
        db.flush()
    return row


def collect_nvd(db: Session) -> dict:
    end = utcnow()
    cursor = _cursor(db, "nvd_last_mod")
    start = parse_iso(cursor.value) if cursor.value else end - timedelta(days=2)
    if start is None or end - start > timedelta(days=120):
        start = end - timedelta(days=120)
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 50,
        "startIndex": 0,
    }
    headers = {}
    if settings.nvd_api_key.strip():
        headers["apiKey"] = settings.nvd_api_key.strip()
    else:
        log_skip("nvd")
    try:
        payload = fetch_json(f"{NVD_URL}?{urlencode(params)}", headers=headers, max_bytes=8_000_000, limiter=nvd_limiter())
    except UpstreamError as exc:
        note_exception(db, "nvd", exc)
        return {"stored": 0, "error": str(exc), "rejected": exc.status in {401, 403}}
    except Exception as exc:
        note_exception(db, "nvd", exc)
        return {"stored": 0, "error": str(exc)[:300]}
    stored = 0
    for item in payload.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue
        descriptions = cve.get("descriptions") or []
        english = next((row.get("value") for row in descriptions if row.get("lang") == "en"), "")
        vendors, products = _products(cve.get("configurations") or [])
        score, severity = _cvss(cve.get("metrics") or {})
        interesting = score >= 8 or any(vendor in " ".join(vendors).casefold() for vendor in WATCHED_VENDORS)
        if not interesting:
            continue
        references = [ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")][:12]
        references.append(f"https://nvd.nist.gov/vuln/detail/{cve_id}")
        upsert_cve(
            db,
            cve_id,
            title=cve_id,
            description=(english or "")[:4000],
            cvss=score,
            severity=severity,
            vendors=vendors,
            products=products,
            published=parse_iso(cve.get("published")),
            references=list(dict.fromkeys(references)),
            source="nvd",
            mitigation=SAFE_MITIGATION,
        )
        stored += 1
    cursor.value = end.strftime("%Y-%m-%dT%H:%M:%S")
    cursor.updated_at = end
    record(db, "nvd", status="ok", success=True, detail="" if settings.nvd_api_key.strip() else "Completed without an API key")
    return {"stored": stored, "received": len(payload.get("vulnerabilities") or []), "window_start": params["lastModStartDate"]}


def collect_kev(db: Session) -> dict:
    payload = fetch_json(KEV_URL, max_bytes=20_000_000)
    version = str(payload.get("catalogVersion") or payload.get("dateReleased") or "")
    cursor = _cursor(db, "kev_catalog")
    if version and cursor.value == version:
        return {"stored": 0, "unchanged": True, "catalog": version}
    stored = 0
    changed = 0
    for item in payload.get("vulnerabilities") or []:
        cve_id = item.get("cveID")
        if not cve_id:
            continue
        vendor = item.get("vendorProject") or ""
        product = item.get("product") or ""
        ransomware = str(item.get("knownRansomwareCampaignUse") or "").lower() == "known"
        action = item.get("requiredAction") or SAFE_MITIGATION
        upsert_cve(
            db,
            cve_id,
            title=item.get("vulnerabilityName") or cve_id,
            description=(item.get("shortDescription") or "")[:4000],
            vendors=[vendor] if vendor else None,
            products=[product] if product else None,
            kev=True,
            exploited=True,
            ransomware_use=ransomware,
            published=parse_iso(item.get("dateAdded")),
            mitigation=action[:2000],
            references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            source="cisa-kev",
        )
        stored += 1
        changed += 1
    cursor.value = version or str(payload.get("count") or stored)
    cursor.updated_at = utcnow()
    logger.info("KEV catalog stored %s entries", stored)
    return {"stored": stored, "changed": changed, "catalog": payload.get("count"), "version": version}

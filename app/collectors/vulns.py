"""NVD API 2.0 and the official CISA KEV catalog. No exploit detail is stored."""

from __future__ import annotations

import logging
from datetime import timedelta
from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import UpstreamError, fetch_json
from app.models import CVE, CollectionCursor, CveConfigNode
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


def parse_cvss(metrics: dict) -> tuple[float | None, str, str]:
    """Prefer CVSS v4.0, then v3.1, v3.0, then v2. A missing score is not zero and not critical."""
    order = (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    )
    for key, version in order:
        values = metrics.get(key) or []
        if not values:
            continue
        data = values[0].get("cvssData") or {}
        raw = data.get("baseScore", values[0].get("baseScore"))
        if raw is None or raw == "":
            continue
        severity = str(data.get("baseSeverity") or values[0].get("baseSeverity") or "")
        return float(raw), severity.upper(), version
    return None, "N/A", ""


def _cvss(metrics: dict) -> tuple[float, str]:
    score, severity, _version = parse_cvss(metrics)
    if score is None:
        return 0.0, "N/A"
    return score, severity or "N/A"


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


def _cpe_parts(criteria: str) -> tuple[str, str, str]:
    parts = (criteria or "").split(":")
    if len(parts) < 5:
        return "", "", ""
    exact = parts[5] if len(parts) > 5 else ""
    return parts[3], parts[4].replace("_", " "), exact


def store_configurations(db: Session, cve_id: str, configurations: list) -> int:
    from sqlalchemy import delete

    db.execute(delete(CveConfigNode).where(CveConfigNode.cve_id == cve_id))
    written = 0
    for index, config in enumerate(configurations or []):
        nodes = list(config.get("nodes") or [])
        while nodes:
            node = nodes.pop(0)
            operator = str(node.get("operator") or "OR")[:8]
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria") or ""
                vendor, product, exact = _cpe_parts(criteria)
                db.add(
                    CveConfigNode(
                        cve_id=cve_id,
                        node_index=index,
                        operator=operator,
                        vulnerable=bool(match.get("vulnerable", True)),
                        criteria=criteria[:400],
                        vendor=vendor[:200],
                        product=product[:200],
                        exact_version="" if exact in {"*", "-"} else exact[:80],
                        version_start_including=str(match.get("versionStartIncluding") or "")[:80],
                        version_start_excluding=str(match.get("versionStartExcluding") or "")[:80],
                        version_end_including=str(match.get("versionEndIncluding") or "")[:80],
                        version_end_excluding=str(match.get("versionEndExcluding") or "")[:80],
                    )
                )
                written += 1
            nodes.extend(node.get("children") or [])
    return written


def _interesting(cve_id: str, score: float | None, vendors: list[str], existing: bool) -> bool:
    if existing:
        return True
    if score is not None and score >= 7:
        return True
    blob = " ".join(vendors).casefold()
    return any(vendor in blob for vendor in WATCHED_VENDORS)


def store_nvd_cve(db: Session, item: dict) -> str | None:
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return None
    descriptions = cve.get("descriptions") or []
    english = next((row.get("value") for row in descriptions if row.get("lang") == "en"), "")
    configurations = cve.get("configurations") or []
    vendors, products = _products(configurations)
    score, severity, version = parse_cvss(cve.get("metrics") or {})
    existing = db.scalar(select(CVE.cve_id).where(CVE.cve_id == cve_id)) is not None
    if not _interesting(cve_id, score, vendors, existing):
        return None
    references = [ref.get("url") for ref in (cve.get("references") or []) if ref.get("url")][:12]
    references.append(f"https://nvd.nist.gov/vuln/detail/{cve_id}")
    upsert_cve(
        db,
        cve_id,
        title=cve_id,
        description=(english or "")[:4000],
        cvss=0.0 if score is None else score,
        severity=severity or "N/A",
        cvss_version=version,
        vendors=vendors,
        products=products,
        published=parse_iso(cve.get("published")),
        last_modified=parse_iso(cve.get("lastModified")),
        fetched_at=utcnow(),
        references=list(dict.fromkeys(references)),
        source="nvd",
        mitigation=SAFE_MITIGATION,
    )
    store_configurations(db, cve_id, configurations)
    return cve_id


def _nvd_headers() -> dict:
    if settings.nvd_api_key.strip():
        return {"apiKey": settings.nvd_api_key.strip()}
    log_skip("nvd")
    return {}


def collect_epss(db: Session, cve_ids: list[str]) -> dict:
    ids = [item for item in dict.fromkeys(cve_ids) if item]
    if not ids:
        return {"updated": 0}
    updated = 0
    errors = []
    for offset in range(0, min(len(ids), 300), 100):
        batch = ids[offset : offset + 100]
        try:
            payload = fetch_json(
                "https://api.first.org/data/v1/epss?" + urlencode({"cve": ",".join(batch)}),
                max_bytes=2_000_000,
            )
        except Exception as exc:
            errors.append(str(exc)[:200])
            continue
        for item in payload.get("data") or []:
            row = db.scalar(select(CVE).where(CVE.cve_id == item.get("cve")))
            if row is None:
                continue
            try:
                row.epss = float(item.get("epss") or 0)
                row.epss_percentile = float(item.get("percentile") or 0)
            except (TypeError, ValueError):
                continue
            updated += 1
    return {"updated": updated, "errors": errors}


def enrich_kev_from_nvd(db: Session, *, limit: int = 30) -> dict:
    """KEV rows have no CVSS. Fill the score from NVD and never call a missing score critical."""
    rows = db.scalars(select(CVE).where(CVE.kev.is_(True), CVE.cvss_version == "").limit(limit)).all()
    enriched = []
    for row in rows:
        try:
            payload = fetch_json(
                f"{NVD_URL}?{urlencode({'cveId': row.cve_id})}",
                headers=_nvd_headers(),
                max_bytes=4_000_000,
                limiter=nvd_limiter(),
            )
        except UpstreamError as exc:
            note_exception(db, "nvd", exc)
            return {"enriched": len(enriched), "rejected": exc.status in {401, 403}, "error": "key rejected" if exc.status in {401, 403} else str(exc)}
        except Exception as exc:
            return {"enriched": len(enriched), "error": str(exc)[:200]}
        items = payload.get("vulnerabilities") or []
        if not items:
            row.cvss_version = "n/a"
            row.severity = row.severity or "N/A"
            continue
        store_nvd_cve(db, items[0])
        kept = db.scalar(select(CVE).where(CVE.cve_id == row.cve_id))
        if kept is not None:
            kept.kev = True
            kept.exploited = True
        enriched.append(row.cve_id)
    return {"enriched": len(enriched), "cves": enriched}


def collect_nvd(db: Session) -> dict:
    end = utcnow()
    cursor = _cursor(db, "nvd_last_mod")
    start = parse_iso(cursor.value) if cursor.value else end - timedelta(days=7)
    if start is None or end - start > timedelta(days=120):
        start = end - timedelta(days=120)
    window_end = start + timedelta(days=120)
    if window_end > end:
        window_end = end
    headers = _nvd_headers()
    start_index = 0
    stored_ids: list[str] = []
    received = 0
    pages = 0
    total = None
    window_start = start.strftime("%Y-%m-%dT%H:%M:%S.000")
    window_stop = window_end.strftime("%Y-%m-%dT%H:%M:%S.000")
    while pages < 20:
        params = {
            "lastModStartDate": window_start,
            "lastModEndDate": window_stop,
            "resultsPerPage": 100,
            "startIndex": start_index,
        }
        try:
            payload = fetch_json(f"{NVD_URL}?{urlencode(params)}", headers=headers, max_bytes=8_000_000, limiter=nvd_limiter())
        except UpstreamError as exc:
            note_exception(db, "nvd", exc)
            rejected = exc.status in {401, 403}
            return {"stored": len(stored_ids), "received": received, "error": "key rejected" if rejected else str(exc), "rejected": rejected}
        except Exception as exc:
            note_exception(db, "nvd", exc)
            return {"stored": len(stored_ids), "received": received, "error": str(exc)[:300], "rejected": False}
        vulns = payload.get("vulnerabilities") or []
        total = int(payload.get("totalResults") or 0)
        received += len(vulns)
        for item in vulns:
            cve_id = store_nvd_cve(db, item)
            if cve_id:
                stored_ids.append(cve_id)
        pages += 1
        if not vulns:
            break
        start_index += len(vulns)
        if total and start_index >= total:
            break
    epss = collect_epss(db, stored_ids)
    cursor.value = window_stop.replace(".000", "")
    cursor.updated_at = end
    detail = "" if settings.nvd_api_key.strip() else "Completed without an API key"
    record(db, "nvd", status="ok", success=True, detail=detail)
    return {
        "stored": len(stored_ids),
        "received": received,
        "pages": pages,
        "window_start": window_start,
        "window_end": window_stop,
        "epss": epss,
        "rejected": False,
    }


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
        existing = db.scalar(select(CVE).where(CVE.cve_id == cve_id))
        row = upsert_cve(
            db,
            cve_id,
            title=item.get("vulnerabilityName") or cve_id,
            description=(item.get("shortDescription") or "")[:4000],
            vendors=[vendor] if vendor else None,
            products=[product] if product else None,
            kev=True,
            exploited=True,
            ransomware_use=ransomware,
            kev_date_added=parse_iso(item.get("dateAdded")),
            mitigation=action[:2000],
            references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            source=None if existing is not None and existing.source == "nvd" else "cisa-kev",
        )
        if row is not None and not row.cvss_version and (row.severity or "") == "":
            row.severity = "N/A"
        if row is not None and row.published is None:
            row.published = parse_iso(item.get("dateAdded"))
        stored += 1
        changed += 1
    cursor.value = version or str(payload.get("count") or stored)
    cursor.updated_at = utcnow()
    enriched = enrich_kev_from_nvd(db)
    logger.info("KEV catalog stored %s entries", stored)
    return {"stored": stored, "changed": changed, "catalog": payload.get("count"), "version": version, "nvd": enriched}

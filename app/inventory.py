"""Endpoint software inventory cleaning, tiering, and idempotent import."""

from __future__ import annotations

import csv
import html
import io
import logging
import re
import unicodedata
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import ROOT, settings
from app.models import Application, ApplicationAlias, ApplicationRaw, ImportReport
from app.timeutil import utcnow

logger = logging.getLogger(__name__)

VENDOR_ALIASES = {
    "microsoft": "Microsoft",
    "microsoft corporation": "Microsoft",
    "oracle": "Oracle",
    "oracle america": "Oracle",
    "oracle corporation": "Oracle",
    "google": "Google",
    "google llc": "Google",
    "google inc": "Google",
    "google inc.": "Google",
    "adobe": "Adobe",
    "adobe systems": "Adobe",
    "adobe systems incorporated": "Adobe",
    "citrix": "Citrix",
    "citrix systems": "Citrix",
    "connectwise": "ConnectWise",
    "sentinelone": "SentinelOne",
    "teamviewer": "TeamViewer",
    "anydesk": "AnyDesk",
    "fortinet": "Fortinet",
    "palo alto networks": "Palo Alto Networks",
    "forcepoint": "Forcepoint",
    "veeam": "Veeam",
    "veeam software": "Veeam",
    "sap": "SAP",
    "sap se": "SAP",
    "mozilla": "Mozilla",
    "canonical": "Ubuntu",
    "ubuntu": "Ubuntu",
    "redhat": "Red Hat",
    "red hat": "Red Hat",
    "red hat inc": "Red Hat",
    "centos": "CentOS",
    "fedora": "Fedora",
    "debian": "Debian",
    "igor pavlov": "Igor Pavlov",
    "winrar": "RARLAB",
    "rarlab": "RARLAB",
}

OS_VENDORS = {"ubuntu", "canonical", "centos", "red hat", "redhat", "fedora", "debian", "oracle america"}
_COMPANY_SUFFIX = re.compile(r"\b(incorporated|corporation|corp|inc|llc|ltd|limited|gmbh|company|co)\b\.?", re.I)
_VERSION = re.compile(
    r"(?i)\b(?:version|ver|v)?\s*\d{1,4}(?:\.\d+){0,4}\b|\b(?:19|20)\d{2}\b|\b(x86|x64|amd64|win32|win64)\b"
)


def clean_text(value: object) -> str:
    text = "" if value is None else str(value)
    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\xa0", " ").replace("\u200b", "")
    text = re.sub(r"\s+", " ", text).strip()
    return text.strip("-").strip()


def as_int(value: object) -> int:
    text = clean_text(value)
    if not text:
        return 0
    try:
        return max(0, int(float(text)))
    except ValueError:
        digits = re.sub(r"[^0-9.]", "", text)
        if not digits:
            return 0
        try:
            return max(0, int(float(digits)))
        except ValueError:
            return 0


def canonical_vendor(vendor: str) -> str:
    text = clean_text(vendor)
    if not text or text.casefold() in {"unknown", "n/a", "none", "null", "-"}:
        return "unknown"
    folded = text.casefold()
    if "@" in folded and "ubuntu" in folded:
        return "Ubuntu"
    if folded in VENDOR_ALIASES:
        return VENDOR_ALIASES[folded]
    simplified = _COMPANY_SUFFIX.sub(" ", folded)
    simplified = re.sub(r"[^a-z0-9+]+", " ", simplified).strip()
    simplified = re.sub(r"\s+", " ", simplified)
    if simplified in VENDOR_ALIASES:
        return VENDOR_ALIASES[simplified]
    return text


def word_hit(text: str, token: str) -> bool:
    token = (token or "").strip()
    if not token or not text:
        return False
    if token.casefold() == "java":
        pattern = r"(?i)(?<![a-z0-9])java(?!script\b)(?![a-z0-9])"
    else:
        pattern = rf"(?i)(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])"
    return re.search(pattern, text) is not None


def product_family(name: str, vendor: str) -> str:
    text = clean_text(name)
    text = _VERSION.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip(" -_")
    if vendor and vendor.casefold() not in {"", "unknown"}:
        prefix = vendor.casefold() + " "
        if text.casefold().startswith(prefix):
            text = text[len(prefix) :].strip()
    if re.search(r"(?i)visual c\+\+", text) and re.search(r"(?i)redistributable", text):
        return "Visual C++ Redistributable"
    if re.fullmatch(r"(?i)java(?:\s+se|\s+runtime(?:\s+environment)?|\s+jre|\s+jdk)?", text or ""):
        return "Java"
    return text or clean_text(name) or "unknown"


def load_must_watch(path: Path | None = None) -> list[dict]:
    file_path = path or (ROOT / "config" / "must_watch.yaml")
    if not file_path.exists():
        return []
    try:
        import yaml

        data = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
    except Exception:
        logger.info("Must-watch file could not be read: %s", file_path.name)
        return []
    products = data.get("products") if isinstance(data, dict) else None
    if not isinstance(products, list):
        return []
    cleaned = []
    for item in products:
        names = []
        if isinstance(item, dict):
            names = [clean_text(name) for name in item.get("names") or [] if clean_text(name)]
        elif isinstance(item, str):
            names = [clean_text(item)]
        if names:
            cleaned.append({"names": names})
    return cleaned


def is_must_watch(name: str, vendor: str, rules: list[dict] | None = None) -> bool:
    blob = f"{vendor} {name}"
    for rule in rules if rules is not None else load_must_watch():
        if any(word_hit(blob, token) for token in rule.get("names") or []):
            return True
    return False


def classify_category(name: str, vendor: str) -> str:
    blob = f"{vendor} {name}".casefold()
    if "visual c++" in blob or "redistributable" in blob:
        return "runtime_redistributable"
    if any(token in blob for token in ("sentinelone", "crowdstrike", "windows defender", "defender", "symantec", "mcafee", "eset", "kaspersky", "carbon black", "cortex xdr")):
        return "endpoint_security"
    if any(token in blob for token in ("screenconnect", "connectwise", "teamviewer", "anydesk", "splashtop", "logmein", "bomgar", "beyondtrust")):
        return "remote_access"
    if any(token in blob for token in ("globalprotect", "forticlient", "anyconnect", "pulse secure", "openvpn", "wireguard", "forcepoint", "zscaler")):
        return "remote_access"
    if any(word_hit(blob, token) for token in ("chrome", "firefox", "safari", "opera", "brave")) or "microsoft edge" in blob:
        return "browser"
    if word_hit(blob, "java") or any(token in blob for token in ("jre", "jdk", ".net", "python", "node.js", "nodejs")):
        if "javascript" not in blob:
            return "runtime"
    if any(token in blob for token in ("microsoft 365", "office", "outlook", "powerpoint", "excel", "word", "onenote", "teams", "acrobat")):
        return "office_productivity"
    if any(token in blob for token in ("mysql", "postgres", "mongodb", "mariadb", "sql server")) or word_hit(blob, "micros") or (
        word_hit(blob, "oracle") and word_hit(blob, "pos")
    ):
        return "database"
    vendor_key = vendor.casefold()
    if vendor_key in OS_VENDORS or "ubuntu" in blob or vendor_key == "oracle america":
        if not any(token in blob for token in ("micros", "pos", "java")):
            return "os_package"
    if re.search(r"(?i)^(lib|python3-|fonts-|linux-)", name):
        return "os_package"
    return "other"


def criticality_for(category: str, endpoints: int, must_watch: bool) -> int:
    if must_watch or category in {"endpoint_security", "remote_access", "browser"}:
        return 5 if endpoints >= 1000 else 4
    if category in {"runtime", "office_productivity", "database"}:
        return 4 if endpoints >= 500 else 3
    if endpoints >= 1000:
        return 3
    return 2 if endpoints >= 100 else 1


def assign_tier(row: dict, rank: int, top_n: int, rules: list[dict]) -> str:
    if is_must_watch(row["name"], row["vendor"], rules):
        return "monitored"
    if row["category"] == "os_package" and row["endpoints"] < 10:
        return "ignored"
    if row["endpoints"] <= 1 and row["vendor"] == "unknown":
        return "ignored"
    if rank <= top_n:
        return "monitored"
    return "low_priority"


def prepare_rows(records: list[dict], *, top_n: int | None = None, rules: list[dict] | None = None) -> tuple[list[dict], dict]:
    """Clean, merge, classify, and tier inventory records. `records` use the CSV column names."""
    rules = rules if rules is not None else load_must_watch()
    limit = top_n or settings.inventory_monitor_top_n
    read = 0
    merged: dict[tuple[str, str], dict] = {}
    unmapped: dict[str, int] = {}
    for record in records:
        read += 1
        raw_name = clean_text(record.get("Name") or record.get("name"))
        raw_vendor = clean_text(record.get("Vendor") or record.get("vendor"))
        if not raw_name:
            continue
        vendor = canonical_vendor(raw_vendor)
        family = product_family(raw_name, vendor)
        key = (family.casefold(), vendor.casefold())
        versions = as_int(record.get("Number of Versions") or record.get("versions"))
        endpoints = as_int(record.get("Number of Endpoints") or record.get("endpoints"))
        bucket = merged.get(key)
        if bucket is None:
            bucket = {
                "name": family,
                "vendor": vendor,
                "versions": versions,
                "endpoints": endpoints,
                "raw": [],
            }
            merged[key] = bucket
        else:
            bucket["endpoints"] += endpoints
            bucket["versions"] = max(bucket["versions"], versions)
        version_text = clean_text(record.get("Version") or record.get("version") or "")
        bucket.setdefault("version_strings", [])
        if version_text and not re.fullmatch(r"\d+", version_text) and version_text not in bucket["version_strings"]:
            bucket["version_strings"].append(version_text[:120])
        bucket["raw"].append(
            {"raw_name": raw_name, "raw_vendor": raw_vendor or "unknown", "versions": versions, "endpoints": endpoints}
        )
        alias_key = re.sub(r"[^a-z0-9+]+", " ", raw_vendor.casefold()).strip()
        simplified = re.sub(r"\s+", " ", _COMPANY_SUFFIX.sub(" ", alias_key)).strip()
        if vendor != "unknown" and simplified and simplified not in VENDOR_ALIASES and alias_key not in VENDOR_ALIASES:
            if "@" not in raw_vendor:
                unmapped[raw_vendor] = unmapped.get(raw_vendor, 0) + endpoints
    rows = []
    for bucket in merged.values():
        category = classify_category(bucket["name"], bucket["vendor"])
        rows.append(
            {
                "name": bucket["name"],
                "normalized_name": bucket["name"].casefold(),
                "vendor": bucket["vendor"],
                "normalized_vendor": bucket["vendor"].casefold(),
                "category": category,
                "versions": bucket["versions"],
                "endpoints": bucket["endpoints"],
                "raw": bucket["raw"],
                "must_watch": is_must_watch(bucket["name"], bucket["vendor"], rules),
                "version_strings": bucket.get("version_strings") or [],
            }
        )
    ranked = sorted(rows, key=lambda item: (-item["endpoints"], item["name"].casefold()))
    for index, row in enumerate(ranked, start=1):
        row["tier"] = assign_tier(row, index, limit, rules)
        row["monitored"] = row["tier"] == "monitored"
        row["criticality"] = criticality_for(row["category"], row["endpoints"], row["must_watch"])
    categories: dict[str, int] = {}
    tiers: dict[str, int] = {}
    for row in ranked:
        categories[row["category"]] = categories.get(row["category"], 0) + 1
        tiers[row["tier"]] = tiers.get(row["tier"], 0) + 1
    review = [{"vendor": name, "endpoints": count} for name, count in sorted(unmapped.items(), key=lambda item: item[1], reverse=True)[:30]]
    report = {
        "rows_read": read,
        "merged": len(ranked),
        "tiers": tiers,
        "categories": categories,
        "unmapped_vendors": review,
        "top_n": limit,
    }
    return ranked, report


def read_inventory_csv(path: Path | None = None, text: str | None = None) -> list[dict]:
    if text is None:
        if path is None:
            raise ValueError("An inventory file is required")
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    return list(csv.DictReader(io.StringIO(text)))


def read_inventory_xlsx(content: bytes) -> list[dict]:
    from openpyxl import load_workbook

    book = load_workbook(io.BytesIO(content), read_only=True, data_only=True)
    sheet = book.active
    rows = list(sheet.iter_rows(values_only=True))
    book.close()
    if not rows:
        return []
    header = [clean_text(cell) for cell in rows[0]]
    records = []
    for row in rows[1:]:
        if row is None:
            continue
        records.append({header[index]: value for index, value in enumerate(row) if index < len(header) and header[index]})
    return records


def import_inventory(
    db: Session,
    *,
    path: Path | None = None,
    text: str | None = None,
    content: bytes | None = None,
    filename: str = "",
    top_n: int | None = None,
) -> dict:
    errors = []
    if content is not None and filename.lower().endswith(".xlsx"):
        records = read_inventory_xlsx(content)
    elif path is not None and path.suffix.lower() == ".xlsx":
        records = read_inventory_xlsx(path.read_bytes())
    else:
        records = read_inventory_csv(path, text)
    for index, record in enumerate(records, start=2):
        if not clean_text(record.get("Name") or record.get("name")):
            errors.append({"row": index, "error": "Name is required"})
    rows, report = prepare_rows(records, top_n=top_n)
    rules = load_must_watch()
    existing = {
        (app.normalized_name, app.normalized_vendor): app
        for app in db.scalars(select(Application)).all()
    }
    alias_index = {(row.application_id, row.alias) for row in db.scalars(select(ApplicationAlias)).all()}
    raw_index = {
        (row.application_id, row.raw_name, row.raw_vendor): row
        for row in db.scalars(select(ApplicationRaw)).all()
    }
    saved = 0
    seen_keys = {(row["normalized_name"], row["normalized_vendor"]) for row in rows}
    pending: list[tuple[Application, dict]] = []

    def _apply(current: Application, row: dict) -> None:
        current.name = row["name"][:300]
        current.vendor = row["vendor"][:300]
        current.category = row["category"]
        current.criticality = row["criticality"]
        current.total_endpoints = row["endpoints"]
        current.max_versions = row["versions"]
        current.updated_at = utcnow()
        current.active = True
        if not current.tier_locked and not current.muted:
            current.tier = row["tier"]
            current.monitored = row["monitored"]

    def _attach(current: Application, row: dict) -> None:
        alias_values = {row["name"]}
        alias_values.update(item["raw_name"] for item in row["raw"])
        if row["must_watch"]:
            blob = f"{row['vendor']} {row['name']}"
            for rule in rules:
                if any(word_hit(blob, token) for token in rule["names"]):
                    alias_values.update(rule["names"])
        for alias in alias_values:
            label = alias.strip()[:300]
            if not label or (current.id, label) in alias_index:
                continue
            db.add(ApplicationAlias(application_id=current.id, alias=label))
            alias_index.add((current.id, label))
        seen_raw = set()
        for item in row["raw"]:
            identity = (item["raw_name"][:400], item["raw_vendor"][:400])
            if identity in seen_raw:
                continue
            seen_raw.add(identity)
            key = (current.id, identity[0], identity[1])
            found = raw_index.get(key)
            if found is None:
                found = ApplicationRaw(
                    application_id=current.id,
                    raw_name=identity[0],
                    raw_vendor=identity[1],
                    versions=item["versions"],
                    endpoints=item["endpoints"],
                )
                db.add(found)
                raw_index[key] = found
            else:
                found.versions = item["versions"]
                found.endpoints = item["endpoints"]
        from app.models import ApplicationVersion
        from app.upsert import upsert

        for version in row.get("version_strings") or []:
            upsert(
                db,
                ApplicationVersion,
                keys={"application_id": current.id, "version": version[:120]},
                values={"source": "import", "endpoints": row["endpoints"]},
            )

    def _flush_pending() -> None:
        if not pending:
            return
        db.flush()
        for app, item in pending:
            _attach(app, item)
        pending.clear()

    for row in rows:
        key = (row["normalized_name"], row["normalized_vendor"])
        current = existing.get(key)
        if current is None:
            current = Application(
                name=row["name"][:300],
                normalized_name=row["normalized_name"][:300],
                vendor=row["vendor"][:300],
                normalized_vendor=row["normalized_vendor"][:300],
                created_at=utcnow(),
            )
            db.add(current)
            existing[key] = current
            pending.append((current, row))
        _apply(current, row)
        saved += 1
        if current.id is not None:
            _attach(current, row)
        if len(pending) >= 400:
            _flush_pending()
    _flush_pending()
    for key, app in existing.items():
        if key not in seen_keys and app.active:
            app.active = False
    report["errors"] = errors
    report["inactivated"] = sum(1 for key, app in existing.items() if key not in seen_keys and not app.active)
    stored = ImportReport(rows_read=report["rows_read"], merged=report["merged"], report=report, created_at=utcnow())
    db.add(stored)
    db.flush()
    report["applications"] = saved
    logger.info(
        "Inventory import read %s rows, merged %s, tiers %s",
        report["rows_read"],
        report["merged"],
        report["tiers"],
    )
    return report


def find_application(db: Session, text: str | None) -> Application | None:
    if not text:
        return None
    folded = text.strip().casefold()
    direct = db.scalar(select(Application).where(Application.normalized_name == folded))
    if direct:
        return direct
    named = db.scalar(select(Application).where(Application.name.ilike(text.strip())))
    if named:
        return named
    alias = db.scalar(select(ApplicationAlias).where(ApplicationAlias.alias.ilike(text.strip())))
    if alias:
        return db.get(Application, alias.application_id)
    contained = []
    for app in db.scalars(select(Application).where(Application.active.is_(True))).all():
        if word_hit(folded, app.normalized_name) or word_hit(app.normalized_name, folded):
            contained.append(app)
    if not contained:
        return None
    return max(contained, key=lambda app: app.total_endpoints)

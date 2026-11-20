"""Blocklist and executive exports. Firewall actions default to alert, not automatic block."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timedelta

from openpyxl import Workbook
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.indicators import HASH_TYPES, NETWORK_TYPES, is_exportable
from app.models import IOC, IOCSighting
from app.queries import SearchFilters, dashboard, list_cves, list_darkweb, list_phishing
from app.timeutil import iso, start_of_today

DEFENDER_TYPES = {
    "ipv4": "IpAddress",
    "ipv6": "IpAddress",
    "domain": "DomainName",
    "url": "Url",
    "md5": "FileMd5",
    "sha1": "FileSha1",
    "sha256": "FileSha256",
}


def _sources(db: Session, iocs: list[IOC]) -> dict[int, str]:
    if not iocs:
        return {}
    rows = db.scalars(
        select(IOCSighting).where(IOCSighting.ioc_id.in_([ioc.id for ioc in iocs])).order_by(IOCSighting.seen_at.desc())
    ).all()
    found: dict[int, str] = {}
    for row in rows:
        found.setdefault(row.ioc_id, row.source)
    return found


def candidate_iocs(db: Session, *, since: datetime | None = None, include_demo: bool = False) -> list[IOC]:
    allow_demo = include_demo and not settings.is_production
    stmt = select(IOC)
    if since:
        stmt = stmt.where(IOC.last_seen >= since)
    if not allow_demo:
        stmt = stmt.where(IOC.demo.is_(False))
    rows = db.scalars(stmt.order_by(IOC.last_seen.desc()).limit(5000)).all()
    return [row for row in rows if is_exportable(row.ioc_type, row.normalized)]


def sentinel_rows(db: Session, *, since: datetime | None = None, include_demo: bool = False) -> list[dict]:
    sources = None
    iocs = candidate_iocs(db, since=since, include_demo=include_demo)
    sources = _sources(db, iocs)
    rows = []
    for ioc in iocs:
        rows.append(
            {
                "SearchKey": ioc.value,
                "IOCType": ioc.ioc_type,
                "IOCValue": ioc.value,
                "ThreatActor": ioc.actor_name,
                "Source": sources.get(ioc.id, ""),
                "DateAdded": (ioc.last_seen or ioc.first_seen).date().isoformat(),
            }
        )
    return rows


def _csv(rows: list[dict], fieldnames: list[str]) -> bytes:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue().encode("utf-8-sig")


def sentinel_csv(db: Session, **kwargs) -> bytes:
    rows = sentinel_rows(db, **kwargs)
    return _csv(rows, ["SearchKey", "IOCType", "IOCValue", "ThreatActor", "Source", "DateAdded"])


def defender_csv(db: Session, **kwargs) -> bytes:
    rows = []
    expires = (datetime.utcnow() + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for ioc in candidate_iocs(db, **kwargs):
        indicator = DEFENDER_TYPES.get(ioc.ioc_type)
        if not indicator:
            continue
        recommend = "Block" if ioc.risk_level in {"high", "critical"} and ioc.severity >= 80 else "Review"
        rows.append(
            {
                "IndicatorType": indicator,
                "IndicatorValue": ioc.value,
                "Action": "Alert",
                "Severity": ioc.risk_level.title(),
                "Title": f"Alshaya TIP {ioc.ioc_type}",
                "Description": "Review before enforcement. Action is Alert so import does not block by itself.",
                "ExpirationDateTime": expires,
                "RecommendedAction": recommend,
            }
        )
    return _csv(
        rows,
        [
            "IndicatorType",
            "IndicatorValue",
            "Action",
            "Severity",
            "Title",
            "Description",
            "ExpirationDateTime",
            "RecommendedAction",
        ],
    )


def crowdstrike_csv(db: Session, **kwargs) -> bytes:
    rows = []
    for ioc in candidate_iocs(db, **kwargs):
        if ioc.ioc_type not in DEFENDER_TYPES:
            continue
        rows.append(
            {
                "type": ioc.ioc_type,
                "value": ioc.value,
                "action": "detect",
                "severity": ioc.risk_level,
                "description": "Imported from Alshaya TIP for detection. Promote to prevention only after review.",
            }
        )
    return _csv(rows, ["type", "value", "action", "severity", "description"])


def watchguard_csv(db: Session, **kwargs) -> bytes:
    rows = []
    for ioc in candidate_iocs(db, **kwargs):
        if ioc.ioc_type not in NETWORK_TYPES:
            continue
        rows.append(
            {
                "indicator": ioc.value,
                "type": ioc.ioc_type,
                "comment": "Review before enforcement",
            }
        )
    return _csv(rows, ["indicator", "type", "comment"])


def fortinet_text(db: Session, **kwargs) -> bytes:
    lines = ["# Alshaya TIP indicators. Review before enforcement."]
    for ioc in candidate_iocs(db, **kwargs):
        if ioc.ioc_type in NETWORK_TYPES or ioc.ioc_type in HASH_TYPES:
            lines.append(ioc.value)
    return ("\n".join(lines) + "\n").encode("utf-8")


def paloalto_zip(db: Session, **kwargs) -> bytes:
    groups = {"ip": [], "domain": [], "url": []}
    for ioc in candidate_iocs(db, **kwargs):
        if ioc.ioc_type in {"ipv4", "ipv6"}:
            groups["ip"].append(ioc.value)
        elif ioc.ioc_type == "domain":
            groups["domain"].append(ioc.value)
        elif ioc.ioc_type == "url":
            groups["url"].append(ioc.value)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, values in groups.items():
            archive.writestr(f"paloalto_{name}.txt", "\n".join(values) + ("\n" if values else ""))
        archive.writestr(
            "README.txt",
            "External dynamic lists generated by Alshaya TIP.\nReview every indicator before binding the list to a block rule.\n",
        )
    return buffer.getvalue()


def _pdf_safe(value: str) -> str:
    return (value or "").encode("latin-1", "replace").decode("latin-1")


def executive_pdf(db: Session) -> bytes:
    summary = dashboard(db, SearchFilters())
    cves = list_cves(db, SearchFilters(page_size=8), critical_only=True)["items"]
    darkweb = list_darkweb(db, SearchFilters(page_size=8))["items"]
    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, title="Alshaya Threat Intelligence")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Alshaya Group - Executive Threat Brief", styles["Title"]),
        Spacer(1, 8),
        Paragraph(_pdf_safe(f"Generated {iso(datetime.utcnow())}. Figures follow the active dashboard filters."), styles["Normal"]),
        Spacer(1, 8),
        Paragraph(
            _pdf_safe(
                f"Articles {summary['total_articles']}. Incidents {summary['total_incidents']}. "
                f"Indicators {summary['total_iocs']}. Critical CVEs {summary['critical_cves']}. "
                f"Dark-web alerts {summary['darkweb_mentions']}."
            ),
            styles["Normal"],
        ),
        Spacer(1, 8),
        Paragraph("Ransomware leak-site entries are unverified attacker claims. Passwords are not stored.", styles["Italic"]),
        Spacer(1, 12),
        Paragraph("Highest brand risk", styles["Heading2"]),
    ]
    risk_table = [["Brand", "Sector", "Score", "Level"]]
    for item in summary["brand_risk"][:8]:
        risk_table.append([_pdf_safe(item["name"]), item["sector"], str(item["risk_score"]), item["risk_level"]])
    story.append(_table(risk_table))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Critical vulnerabilities", styles["Heading2"]))
    cve_table = [["CVE", "CVSS", "KEV", "Level"]]
    for item in cves:
        cve_table.append([item["cve_id"], f"{item['cvss']:.1f}", "yes" if item["kev"] else "no", item["risk_level"]])
    story.append(_table(cve_table))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Recent exposure alerts", styles["Heading2"]))
    for item in darkweb:
        story.append(Paragraph(_pdf_safe(f"{item['discovered_at']}: {item['title']} ({item['country'] or 'n/a'})"), styles["Normal"]))
        story.append(Spacer(1, 4))
    if summary["demo_data"]:
        story.append(Spacer(1, 12))
        story.append(Paragraph("Sample intelligence is included because SEED_DEMO is enabled.", styles["Italic"]))
    document.build(story)
    return buffer.getvalue()


def _table(data: list[list[str]]):
    table = Table(data, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2933")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke),
            ]
        )
    )
    return table


def excel_report(db: Session, since: datetime | None = None) -> bytes:
    book = Workbook()
    filters = SearchFilters(date_from=since, page_size=200)
    summary = dashboard(db, filters)
    sheet = book.active
    sheet.title = "Summary"
    for key in ("total_articles", "total_incidents", "total_iocs", "critical_cves", "darkweb_mentions"):
        sheet.append([key, summary[key]])
    sheet.append([])
    sheet.append(["brand", "sector", "score", "level"])
    for item in summary["brand_risk"]:
        sheet.append([item["name"], item["sector"], item["score"] if "score" in item else item["risk_score"], item["risk_level"]])
    cve_sheet = book.create_sheet("CVEs")
    cve_sheet.append(["cve_id", "cvss", "kev", "ransomware_use", "risk_level", "mitigation"])
    for item in list_cves(db, filters, critical_only=True)["items"]:
        cve_sheet.append([item["cve_id"], item["cvss"], item["kev"], item["ransomware_use"], item["risk_level"], item["mitigation"]])
    phish = book.create_sheet("Phishing")
    phish.append(["value", "brand", "classification", "confidence", "reason", "country"])
    impersonation = book.create_sheet("Impersonation")
    impersonation.append(["value", "brand", "classification", "confidence", "reason", "country"])
    for item in list_phishing(db, filters)["items"]:
        row = [item["value"], item["brand"], item["classification"], item["confidence"], item["reason"], item.get("country", "")]
        phish.append(row)
        impersonation.append(row)
    dark = book.create_sheet("DarkWeb")
    dark.append(["discovered_at", "type", "title", "country", "actor", "email_domain", "exposure_count", "verified"])
    for item in list_darkweb(db, filters)["items"]:
        dark.append(
            [
                item["discovered_at"],
                item["mention_type"],
                item["title"],
                item["country"],
                item["actor_name"],
                item["email_domain"],
                item["exposure_count"],
                item["verified"],
            ]
        )
    ioc_sheet = book.create_sheet("IOCs")
    ioc_sheet.append(["type", "value", "first_seen", "last_seen", "risk_level", "actor", "exportable", "demo"])
    ioc_stmt = select(IOC).order_by(IOC.last_seen.desc()).limit(1000)
    if since is not None:
        ioc_stmt = ioc_stmt.where(IOC.last_seen >= since)
    for ioc in db.scalars(ioc_stmt).all():
        if ioc.demo and not settings.demo_enabled:
            continue
        ioc_sheet.append([ioc.ioc_type, ioc.value, iso(ioc.first_seen), iso(ioc.last_seen), ioc.risk_level, ioc.actor_name, ioc.exportable, ioc.demo])
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def json_package(db: Session) -> bytes:
    payload = {
        "generated_at": iso(datetime.utcnow()),
        "advisory": "Review indicators before enforcement. Ransomware claims are unverified.",
        "dashboard": dashboard(db, SearchFilters()),
        "sentinel": sentinel_rows(db),
        "critical_cves": list_cves(db, SearchFilters(page_size=50), critical_only=True)["items"],
        "dark_web": list_darkweb(db, SearchFilters(page_size=50))["items"],
        "phishing": list_phishing(db, SearchFilters(page_size=50))["items"],
    }
    return json.dumps(payload, indent=2).encode("utf-8")


def parse_since(value: str | None) -> datetime | None:
    if not value or value == "all":
        return None
    if value == "today":
        return start_of_today()
    if value in {"7d", "7days", "last7"}:
        from app.timeutil import utcnow

        return utcnow() - timedelta(days=7)
    from app.timeutil import parse_iso

    return parse_iso(value)

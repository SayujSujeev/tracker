"""Upgrade checks: filters, inventory, provider status, Excel reports, and the 4 hour cycle.

Filter root causes this file locks in:
- An unknown country or industry used to be ignored, so the API returned every row.
- Source matching was case-sensitive, so a differently cased source returned nothing.
- Dashboard geography, actor counts, CVE totals, and the indicator trend did not all use the same filter.
"""

from __future__ import annotations

import base64
from io import BytesIO
from pathlib import Path

from openpyxl import load_workbook

from app.cache import cache
from app.config import settings
from app.database import session_scope
from app.inventory import as_int, canonical_vendor, classify_category, clean_text, prepare_rows, product_family
from app.models import CVE


FIXTURES = Path(__file__).parent / "fixtures"


def test_cleaning_vendor_and_family():
    assert clean_text(" &lt;ubuntu-devel-discuss@lists.ubuntu.com&gt; ") == "<ubuntu-devel-discuss@lists.ubuntu.com>"
    assert canonical_vendor("&lt;ubuntu-devel-discuss@lists.ubuntu.com&gt;") == "Ubuntu"
    assert canonical_vendor("Microsoft Corporation") == "Microsoft"
    assert canonical_vendor("Oracle America") == "Oracle"
    assert canonical_vendor("Google LLC") == "Google"
    assert canonical_vendor("") == "unknown"
    assert as_int("1.000000") == 1
    assert product_family("Java 8", "Oracle") == "Java"
    assert product_family("Microsoft Visual C++ 2013 Redistributable", "Microsoft") == "Visual C++ Redistributable"
    assert product_family("JavaScript", "Various") == "JavaScript"
    assert classify_category("OneDrive", "Microsoft") != "database"
    assert classify_category("MICROS", "Oracle") == "database"


def test_tiering_and_false_merge():
    rows, report = prepare_rows(
        [
            {"Name": "libfoo", "Vendor": "Ubuntu", "Number of Versions": "1.0", "Number of Endpoints": "5"},
            {"Name": "ScreenConnect", "Vendor": "ConnectWise", "Number of Versions": "2", "Number of Endpoints": "3"},
            {"Name": "Mystery", "Vendor": "", "Number of Versions": "1", "Number of Endpoints": "1"},
            {"Name": "Java 8", "Vendor": "Oracle Corporation", "Number of Versions": "4", "Number of Endpoints": "10000"},
            {"Name": "Java 11", "Vendor": "Oracle", "Number of Versions": "2", "Number of Endpoints": "9000"},
            {"Name": "JavaScript", "Vendor": "Various", "Number of Versions": "1", "Number of Endpoints": "12"},
            {"Name": "Microsoft Visual C++ 2013 Redistributable", "Vendor": "Microsoft Corporation", "Number of Versions": "3.0", "Number of Endpoints": "40"},
        ],
        top_n=1,
    )
    by_name = {row["name"]: row for row in rows}
    assert by_name["Java"]["endpoints"] == 19000
    assert by_name["Java"]["vendor"] == "Oracle"
    assert by_name["Java"]["tier"] == "monitored"
    assert by_name["ScreenConnect"]["tier"] == "monitored"
    assert by_name["libfoo"]["tier"] == "ignored"
    assert by_name["Mystery"]["tier"] == "ignored"
    assert by_name["JavaScript"]["tier"] != "monitored"
    assert "JavaScript" != "Java"
    assert report["rows_read"] == 7
    assert report["merged"] == 6


def test_java_does_not_match_javascript_and_screenconnect_matches(client, admin_headers):
    from app.appmatch import application_risk, match_application
    from app.inventory import import_inventory
    from app.models import Application

    with session_scope() as db:
        db.add(
            CVE(
                cve_id="CVE-2099-1001",
                title="JavaScript engine",
                description="JavaScript type confusion in a browser engine",
                cvss=9.8,
                severity="CRITICAL",
                vendors=["example"],
                products=["javascript"],
                kev=False,
            )
        )
        db.add(
            CVE(
                cve_id="CVE-2099-1002",
                title="Oracle Java SE",
                description="Oracle Java SE runtime component vulnerability.",
                cvss=9.8,
                severity="CRITICAL",
                vendors=["oracle"],
                products=["java se"],
                kev=True,
            )
        )
        db.add(
            CVE(
                cve_id="CVE-2024-1709",
                title="ConnectWise ScreenConnect",
                description="ConnectWise ScreenConnect authentication bypass tracked as CVE-2024-1709.",
                cvss=10.0,
                severity="CRITICAL",
                vendors=["connectwise"],
                products=["screenconnect"],
                kev=True,
            )
        )
        import_inventory(
            db,
            text=(
                "Name,Vendor,Number of Versions,Number of Endpoints\n"
                "Java 8,Oracle Corporation,4,19000\n"
                "JavaScript,Various,1,12\n"
                "ScreenConnect,ConnectWise,2,400\n"
            ),
        )
        java = db.scalar(select_app("Java"))
        script = db.scalar(select_app("JavaScript"))
        screen = db.scalar(select_app("ScreenConnect"))
        match_application(db, java)
        match_application(db, script)
        match_application(db, screen)
        java_ids = {row.cve_id for row in java_cves(db, java)}
        script_ids = {row.cve_id for row in java_cves(db, script)}
        screen_ids = {row.cve_id for row in java_cves(db, screen)}
        assert "CVE-2099-1002" in java_ids
        assert "CVE-2099-1001" not in java_ids
        assert "CVE-2099-1002" not in script_ids
        assert "CVE-2024-1709" in screen_ids
        high = application_risk(cvss=9.8, kev=True, news_exploitation=False, endpoints=19000, criticality=5)
        low = application_risk(cvss=9.8, kev=True, news_exploitation=False, endpoints=5, criticality=5)
        assert high["score"] > low["score"]


def select_app(name: str):
    from sqlalchemy import select

    from app.models import Application

    return select(Application).where(Application.name == name)


def java_cves(db, app):
    from sqlalchemy import select

    from app.models import ApplicationCve

    return db.scalars(select(ApplicationCve).where(ApplicationCve.application_id == app.id)).all()


def test_filters_do_not_silently_drop_or_miss(client, admin_headers):
    unknown = client.get("/api/v1/articles", headers=admin_headers, params={"country": "Narnia"})
    assert unknown.status_code == 200
    assert unknown.json()["total"] == 0
    industry = client.get("/api/v1/articles", headers=admin_headers, params={"industry": "not-an-industry"})
    assert industry.json()["total"] == 0
    source = client.get("/api/v1/articles", headers=admin_headers, params={"source": "sample data"})
    assert source.json()["total"] >= 1
    missing_app = client.get("/api/v1/articles", headers=admin_headers, params={"application": "NoSuchApplication"})
    assert missing_app.json()["total"] == 0
    dashboard = client.get("/api/v1/dashboard/summary", headers=admin_headers, params={"country": "Narnia"})
    body = dashboard.json()
    assert body["total_articles"] == 0
    assert body["active_filters"]["country"] == "Narnia"
    assert body["kev_count"] == 0
    options = client.get("/api/v1/filters/options", headers=admin_headers)
    assert "UAE" in options.json()["countries"]
    assert "Sample data" in options.json()["sources"]


def test_provider_status_hides_keys(client, admin_headers, monkeypatch):
    monkeypatch.setattr(settings, "nvd_api_key", "super-secret-nvd-key")
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    response = client.get("/api/v1/providers/status", headers=admin_headers)
    assert response.status_code == 200, response.text
    assert "super-secret-nvd-key" not in response.text
    providers = {item["provider"]: item for item in response.json()["providers"]}
    assert providers["nvd"]["configured"] is True
    assert providers["virustotal"]["status"] == "not_configured"
    assert "key" not in providers["nvd"] or providers["nvd"].get("key") in (None, "")


def test_rejected_provider_is_visible(monkeypatch):
    from app.provider_status import record, snapshot

    monkeypatch.setattr(settings, "virustotal_api_key", "present-but-hidden")
    with session_scope() as db:
        record(db, "virustotal", status="rejected", detail="HTTP 401", http_status=401)
        item = next(row for row in snapshot(db) if row["provider"] == "virustotal")
        assert item["status"] == "rejected"
        assert item["http_status"] == 401
        assert "present-but-hidden" not in str(item)


def test_excel_from_two_articles(client, admin_headers, monkeypatch):
    screen = (FIXTURES / "screenconnect.html").read_text(encoding="utf-8")
    extra = (FIXTURES / "extradition.html").read_text(encoding="utf-8")

    def fake(url, db):
        if "screen" in url:
            return screen, "fetched"
        return extra, "fetched"

    monkeypatch.setattr("app.article_report.fetch_article_text", fake)
    response = client.post(
        "/api/v1/chat",
        headers=admin_headers,
        json={"question": "Build an IOC report for https://news.example/screenconnect and https://news.example/extradition"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["intent"] == "article_report"
    assert "SecretPass123" not in response.text
    assert "DoNotKeepThis" not in response.text
    raw = base64.b64decode(body["excel_base64"])
    book = load_workbook(BytesIO(raw))
    assert {"Summary", "IOCs", "CVEs", "Phishing", "Actors"} <= set(book.sheetnames)
    blob = " ".join(str(cell) for row in book["IOCs"].iter_rows(values_only=True) for cell in row)
    assert "10.1.2.3" not in blob
    assert "192.168.1.20" not in blob
    assert "203.0.113.10" not in blob
    assert "CVE-2024-1709" in " ".join(str(cell) for row in book["CVEs"].iter_rows(values_only=True) for cell in row)


def test_existing_chat_and_new_questions(client, admin_headers):
    exported = client.post("/api/v1/chat", headers=admin_headers, json={"question": "export last 7 days as Excel"})
    assert exported.status_code == 200, exported.text
    assert exported.json()["download"].endswith("since=7d")
    assert exported.json()["excel_base64"]
    jobs = client.get("/api/v1/jobs", headers=admin_headers)
    assert jobs.status_code == 200
    assert jobs.json()["interval_hours"] == 4


def test_collect_interval_and_lock():
    assert settings.collect_interval_hours == 4
    text = Path("scripts/run_scheduler.py").read_text(encoding="utf-8")
    assert "collect_interval_hours" in text
    assert "collect_cycle" in text
    assert cache.acquire_lock("job:unit", 30) is True
    assert cache.acquire_lock("job:unit", 30) is False
    cache.release_lock("job:unit")
    assert cache.acquire_lock("job:unit", 30) is True
    cache.release_lock("job:unit")

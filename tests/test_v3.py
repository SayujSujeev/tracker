"""V3 checks: CVSS order, vendor/product matching, news de-duplication, locks, versions, and freshness."""

from __future__ import annotations

from datetime import timedelta

from app.collectors.vulns import parse_cvss
from app.database import session_scope
from app.freshness import window_start
from app.queries import shown_cvss, shown_severity
from app.timeutil import utcnow
from app.versions import compare_versions, version_in_range


def test_cvss_prefers_v4_then_v31_and_missing_is_not_critical():
    metrics = {
        "cvssMetricV31": [{"cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}}],
        "cvssMetricV40": [{"cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}],
    }
    score, severity, version = parse_cvss(metrics)
    assert version == "4.0"
    assert score == 9.3
    assert severity == "CRITICAL"
    missing, label, found = parse_cvss({})
    assert missing is None
    assert label == "N/A"
    assert found == ""
    assert shown_cvss(0, "N/A", "") is None
    assert shown_severity(0, "N/A") == "N/A"
    assert shown_cvss(9.8, "CRITICAL", "3.1") == 9.8


def test_version_ranges_cover_oracle_style_and_bounds():
    assert compare_versions("8u391", "8.0.390") > 0
    assert compare_versions("8u391", "8.0.391") == 0
    assert version_in_range("5.15.2", start_including="5.0.0", end_excluding="5.16.0") == "affected"
    assert version_in_range("5.16.0", start_including="5.0.0", end_excluding="5.16.0") == "not_affected"
    assert version_in_range("1.2.3", exact="1.2.3") == "affected"
    assert version_in_range("1.2.3") == "unknown"


def test_java_does_not_match_jenkins_description(client, admin_headers):
    from app.appmatch import match_application
    from app.inventory import import_inventory
    from app.models import CVE

    with session_scope() as db:
        db.add(
            CVE(
                cve_id="CVE-2099-7777",
                title="Jenkins Java runtime",
                description="Jenkins running on Java is affected by a sandbox bypass.",
                cvss=9.1,
                severity="CRITICAL",
                vendors=["jenkins"],
                products=["jenkins"],
                kev=True,
            )
        )
        import_inventory(
            db,
            text="Name,Vendor,Version,Number of Versions,Number of Endpoints\nJava 8,Oracle,8u391,1,100\n",
        )
        from sqlalchemy import select

        from app.models import Application, ApplicationCve, ApplicationVersion

        java = db.scalar(select(Application).where(Application.name == "Java"))
        match_application(db, java)
        ids = {row.cve_id for row in db.scalars(select(ApplicationCve).where(ApplicationCve.application_id == java.id)).all()}
        assert "CVE-2099-7777" not in ids
        stored = db.scalar(select(ApplicationVersion).where(ApplicationVersion.application_id == java.id))
        assert stored is not None
        assert stored.version == "8u391"


def test_news_does_not_stop_at_the_previous_first_entry(monkeypatch):
    from app.collectors.news import collect_news
    from app.models import Article, Feed

    feed = (
        "<?xml version='1.0'?><rss version='2.0'><channel><title>Demo</title>"
        "<item><guid>old</guid><link>https://example.test/old</link><title>Old</title><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>"
        "<item><guid>new</guid><link>https://example.test/new</link><title>New</title></item>"
        "</rss>"
    )
    monkeypatch.setattr("app.collectors.news.fetch_bytes", lambda *args, **kwargs: feed.encode("utf-8"))
    with session_scope() as db:
        row = db.get(Feed, 1) or Feed(name="Unit feed", url="https://example.test/rss", enabled=True)
        if row.id is None:
            db.add(row)
            db.flush()
        row.url = "https://example.test/rss"
        row.enabled = True
        row.last_seen_entry = "https://example.test/old"
        others = db.scalars(__import__("sqlalchemy").select(Feed).where(Feed.id != row.id)).all()
        for item in others:
            item.enabled = False
        first = collect_news(db)
        second = collect_news(db)
        urls = {item.url for item in db.scalars(__import__("sqlalchemy").select(Article).where(Article.feed_name == row.name)).all()}
        undated = db.scalar(__import__("sqlalchemy").select(Article).where(Article.url == "https://example.test/new"))
    assert "https://example.test/new" in urls
    assert "https://example.test/old" in urls
    assert first["created"] >= 1
    assert second["created"] == 0
    assert undated is not None and undated.date_missing is True
    assert undated.fetched_at is not None


def test_default_cve_window_hides_unmodified_old_rows(client, admin_headers):
    from app.models import CVE

    with session_scope() as db:
        db.add(
            CVE(
                cve_id="CVE-2024-0001",
                title="Old untouched issue",
                description="Not modified recently",
                cvss=9.8,
                severity="CRITICAL",
                vendors=["example"],
                products=["widget"],
                published=utcnow() - timedelta(days=400),
                last_modified=utcnow() - timedelta(days=400),
            )
        )
    response = client.get("/api/v1/cves", headers=admin_headers, params={"window": "30d", "q": "CVE-2024-0001"})
    assert response.status_code == 200
    assert response.json()["total"] == 0
    included = client.get("/api/v1/cves", headers=admin_headers, params={"window": "all", "q": "CVE-2024-0001"})
    assert included.json()["total"] == 1
    assert window_start("30d") is not None
    assert window_start("all") is None


def test_lock_owner_and_stale_recovery():
    from app.cache import cache

    owner = "scheduler:test"
    assert cache.acquire_lock("job:phase", 120, owner=owner) is True
    assert cache.acquire_lock("job:phase", 120, owner="scheduler:other") is False
    assert cache.heartbeat_lock("job:phase", owner, 120) is True
    cache.release_lock("job:phase", owner="scheduler:other")
    assert cache.acquire_lock("job:phase", 120, owner="scheduler:other") is False
    removed = cache.clear_locks_for_role("scheduler")
    assert removed >= 1
    assert cache.acquire_lock("job:phase", 30, owner=owner) is True
    cache.release_lock("job:phase", owner=owner)


def test_upsert_survives_a_duplicate_in_the_same_batch():
    from app.models import Impersonation
    from app.upsert import upsert

    with session_scope() as db:
        upsert(db, Impersonation, keys={"value": "dup.example"}, values={"kind": "domain", "classification": "suspicious", "confidence": 0.4, "source": "test"})
        upsert(db, Impersonation, keys={"value": "dup.example"}, values={"kind": "domain", "classification": "malicious", "confidence": 0.8, "source": "test"}, preserve=("first_seen",))
        from sqlalchemy import select

        rows = db.scalars(select(Impersonation).where(Impersonation.value == "dup.example")).all()
        assert len(rows) == 1
        assert rows[0].classification == "malicious"


def test_darkweb_empty_state_explains_disabled_sources(client, admin_headers):
    response = client.get("/api/v1/darkweb", headers=admin_headers, params={"q": "no-such-claim-xyz"})
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 0
    assert "enable" in body["empty_reason"].lower()
    assert "tor" in body["empty_reason"].lower()


def test_run_now_is_accepted_without_waiting(client, admin_headers, monkeypatch):
    monkeypatch.setattr("app.routes.ops.enqueue_job", lambda name: {"status": "accepted", "run_id": 1, "job": name})
    response = client.post("/api/v1/jobs/news", headers=admin_headers)
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"


def test_chat_tools_are_read_only(client, admin_headers):
    from app.llmchat import TOOLS, run_tool

    with session_scope() as db:
        for name in TOOLS:
            if name == "product_search_live":
                continue
            payload = run_tool(db, name, {"q": "Starbucks", "window": "30d", "limit": 3}, role="analyst")
            assert "error" not in payload or payload["error"] != "tool not allowed"
        denied = run_tool(db, "export_excel", {}, role="viewer")
        assert denied["error"]
        unknown = run_tool(db, "drop_database", {}, role="admin")
        assert unknown["error"] == "tool not allowed"


def test_collection_health_endpoint(client):
    response = client.get("/health/collection")
    assert response.status_code == 200
    assert "stale" in response.json()

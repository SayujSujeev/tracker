def _ask(client, headers, question: str):
    response = client.post("/api/v1/chat", headers=headers, json={"question": question})
    assert response.status_code == 200, response.text
    return response.json()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["database"] == "ok"


def test_dashboard_and_questions(client, admin_headers):
    dashboard = client.get("/api/v1/dashboard/summary", headers=admin_headers)
    assert dashboard.status_code == 200
    body = dashboard.json()
    assert body["demo_data"] is True
    assert body["total_articles"] >= 1
    assert body["critical_cves"] >= 1

    threats = _ask(client, admin_headers, "Show all threats against Starbucks in the last 30 days")
    assert threats["intent"] == "brand_threats"
    assert any("Starbucks" in record["title"] for record in threats["records"])
    assert not any("Older Starbucks" in record["title"] for record in threats["records"])

    boots = _ask(client, admin_headers, "Show dark web mentions of Boots")
    assert boots["records"]
    assert "no passwords are stored" in boots["answer"].lower()

    victims = _ask(client, admin_headers, "Show all ransomware victims in UAE")
    assert any(record["victim"] == "Demo Retail LLC" for record in victims["records"])
    assert "unverified" in victims["answer"].lower()

    phishing = _ask(client, admin_headers, "Show phishing domains related to H&M")
    assert any(record["domain"] == "hm-secure-login.com" for record in phishing["records"])

    brands = _ask(client, admin_headers, "Show all Alshaya brands mentioned this month")
    assert brands["records"]

    watchlist = _ask(client, admin_headers, "Generate Sentinel watchlist for today's IOCs")
    assert watchlist["download"].endswith("since=today")

    cves = _ask(client, admin_headers, "Show critical CVEs affecting hospitality")
    assert any(record["cve"] == "CVE-2024-21762" for record in cves["records"])

    actors = _ask(client, admin_headers, "Show threat actors targeting retail")
    assert any(record["actor"] == "LockBit" for record in actors["records"])

    leaks = _ask(client, admin_headers, "Show all leaked credentials for monitored brands")
    assert leaks["records"]
    assert all("@" not in (record["email_domain"] or "") for record in leaks["records"])
    joined = " ".join(str(record) for record in leaks["records"])
    assert "Secret" not in joined

    risk = _ask(client, admin_headers, "What is the current risk score for Starbucks?")
    assert risk["intent"] == "risk"
    assert risk["records"]


def test_ingest_strips_secrets(client, admin_headers):
    response = client.post(
        "/api/v1/darkweb/ingest",
        headers=admin_headers,
        json={
            "source_name": "unit-test",
            "title": "Mailbox exposure mention for Boots",
            "excerpt": "user@boots.com:SecretPass123 password=hunter2 http://leak.onion/dump",
            "mention_type": "credential_exposure",
            "brand": "Boots",
            "email_domain": "boots.com",
            "exposure_count": 3,
            "url": "http://leak.onion/dump",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert "SecretPass123" not in body["excerpt"]
    assert "hunter2" not in body["excerpt"]
    assert body["url"] == ""
    assert body["email_domain"] == "boots.com"


def test_viewer_cannot_export_or_run_jobs(client, admin_headers):
    created = client.post(
        "/api/v1/auth/users",
        headers=admin_headers,
        json={"email": "viewer@test.local", "full_name": "Viewer", "password": "ViewerPassword!234", "role": "viewer"},
    )
    assert created.status_code == 201, created.text
    logged = client.post("/api/v1/auth/login", json={"email": "viewer@test.local", "password": "ViewerPassword!234"})
    headers = {"Authorization": f"Bearer {logged.json()['access_token']}"}
    assert client.post("/api/v1/jobs/news", headers=headers).status_code == 403
    assert client.get("/api/v1/exports/sentinel", headers=headers).status_code == 403
    allowed = client.get("/api/v1/dashboard/summary", headers=headers)
    assert allowed.status_code == 200


def test_sentinel_header(client, admin_headers):
    response = client.get("/api/v1/exports/sentinel?since=today", headers=admin_headers)
    assert response.status_code == 200
    assert response.text.lstrip("\ufeff").splitlines()[0] == "SearchKey,IOCType,IOCValue,ThreatActor,Source,DateAdded"
    assert response.headers["x-tip-advisory"] == "review-before-enforcement"

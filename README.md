# Alshaya Threat Intelligence Platform

Defensive platform for Alshaya Group. It collects public security reporting, tracks vulnerabilities, watches franchise brands, scores risk, and exports indicator lists for review.

The platform does not connect to Tor, crawl criminal marketplaces, store passwords, or ship exploit instructions. Ransomware rows are unverified attacker claims from public disclosure feeds. Firewall and EDR exports default to alert or detect.

## What it covers

1. Threat news from public RSS and advisory feeds, every `COLLECT_INTERVAL_HOURS` (default 4).
2. Indicator extraction for addresses, domains, URLs, mail, hashes, CVEs, YARA rule names, malware families, and actor names.
3. NVD and CISA KEV tracking, with CVSS, exploitation flags, references, and vendor mitigation text.
4. Brand registry for the Alshaya portfolio, analyst-added brands, and discovery from the public brand pages.
5. Dark-web style alerts from `ransomware.live` and from analyst ingest. Focused on MENA, priority industries, and monitored brands.
6. Lookalike domains and mobile-app title watches, classified legitimate, suspicious, or malicious with a confidence score.
7. MENA and industry tagging for UAE, Saudi Arabia, Kuwait, Bahrain, Qatar, Oman, Jordan, Egypt, and Morocco.
8. Optional enrichment through VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, and Shodan. Non-routable addresses are not sent out. Results are cached.
9. Microsoft Sentinel, Microsoft Defender, CrowdStrike, WatchGuard, Palo Alto, and Fortinet exports.
10. Daily Teams brief at 08:00 Asia/Kuwait.
11. Streamlit executive dashboard.
12. Explainable risk scores.
13. Searchable indicator history.
14. Actor tracking with ATT&CK technique labels.
15. An analyst chat that answers the operational questions in the product brief by querying the database.

## Layout

```
app/                 FastAPI, collectors, scoring, exports
frontend/            Streamlit dashboard
scripts/             Database init, one-shot jobs, scheduler
deploy/cron          Cron example
deploy/windows       Task Scheduler registration
docs/DATABASE.md     Table reference
tests/               Unit and API tests
docker-compose.yml   PostgreSQL, Redis, API, scheduler, dashboard
```

## Quick start

See [SETUP.md](SETUP.md) for a first checkout on a new machine, [INSTALLATION.md](INSTALLATION.md) for Windows and Linux setup, and [DEPLOYMENT.md](DEPLOYMENT.md) for production.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python scripts\init_db.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
streamlit run frontend\streamlit_app.py
```

Open `http://127.0.0.1:8501`. The administrator email is `ADMIN_EMAIL`. If `ADMIN_PASSWORD` is empty in development, the generated password is written to `data\initial_admin_password.txt`.

With `SEED_DEMO=true` (the development default) the dashboard contains labeled sample records so the chat questions return answers before the first live collection. Sample rows are excluded from blocklist exports unless a non-production request explicitly includes them.

## Roles

| Role | Access |
| --- | --- |
| executive | Dashboard, chat, PDF, Excel, JSON |
| viewer | Dashboard and chat |
| analyst | Above, plus collection jobs, ingest, brand edits, and blocklist exports |
| admin | Above, plus users, API keys, and the audit log |

Send `Authorization: Bearer <token>` or `X-API-Key`.

## Analyst questions

The chat answers these directly:

- Show all threats against Starbucks in the last 30 days
- Show dark web mentions of Boots
- Show all ransomware victims in UAE
- Show phishing domains related to H&M
- Show all Alshaya brands mentioned this month
- Generate Sentinel watchlist for today's IOCs
- Show critical CVEs affecting hospitality
- Show threat actors targeting retail
- Show all leaked credentials for monitored brands
- What is the current risk score for Starbucks?
- IOCs for a CVE, malware family, or actor
- CVEs affecting an application in the endpoint inventory
- Which of our applications are affected by an article or CVE
- Export the last 7 days as Excel

Credential answers are exposure counts and corporate domains. They never return a password.

## Tests

```powershell
pytest
```

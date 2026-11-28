# Alshaya Threat Intelligence Platform

Defensive platform for Alshaya Group. It collects public security reporting, tracks vulnerabilities against the endpoint inventory, watches franchise brands, scores risk, and exports indicator lists for review.

Collectors stay inside public sources. They do not log in, store passwords, download leaked files, or ship exploit instructions. Ransomware rows are unverified claims. Firewall and EDR exports default to alert or detect.

Tor collection is off until an administrator enables it. The proxy is a separate Compose service and is not published on the host. Read [docs/DARKWEB_AND_TOR.md](docs/DARKWEB_AND_TOR.md) before turning any disclosure source on. Every source in that list ships disabled.

## What it covers

1. Threat news from public RSS and advisory feeds, on one cycle of `COLLECT_INTERVAL_HOURS` (default 4). Each item is stored once, by GUID or canonical URL. NVD uses `lastModStartDate` in windows of at most 120 days. CISA KEV is a catalogue diff and is enriched from NVD when it has no CVSS. A Redis lock has an owner and a heartbeat. One failing job does not stop the others. The scheduler catches up on startup when the last success is older than the interval. That only happens while the host is awake. See [docs/RUNBOOK.md](docs/RUNBOOK.md).
2. Indicator extraction for addresses, domains, URLs, mail, hashes, CVEs, YARA rule names, malware families, and actor names.
3. NVD and CISA KEV tracking, with CVSS, exploitation flags, references, and vendor mitigation text. NVD still runs when `NVD_API_KEY` is empty, on the public rate limit. A key that is rejected (HTTP 401 or 403) is shown as rejected and is not stripped for a silent retry.
4. Endpoint application inventory. A CSV or XLSX of product name, vendor, optional version, version count, and endpoint count is cleaned and merged. Applications missing from a later file become inactive. They are not deleted, and mutes and manual tiers stay. A version can also be typed in. Matching uses the NVD CPE vendor and product and the stored version ranges. Without a version, the row stays version-unverified. Only the monitored tier is matched each cycle. Low priority is matched at most daily. Ignored rows are never matched.
5. Brand registry for the Alshaya portfolio, analyst-added brands, and discovery from the public brand pages.
6. Disclosure alerts from administrator-enabled public sources, plus analyst ingest. Focused on MENA, priority industries, and monitored brands. `ransomware.live` is one of those sources and stays off until enabled.
7. Lookalike domains and impersonation watches, classified legitimate, suspicious, or malicious with a confidence score. Live registration and feed checks stay off unless `LOOKALIKE_LIVE_CHECKS=true`.
8. MENA and industry tagging for UAE, Saudi Arabia, Kuwait, Bahrain, Qatar, Oman, Jordan, Egypt, and Morocco.
9. Optional enrichment through VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, and Shodan. Empty keys are skipped. Non-routable addresses are not sent out. Results are cached. Administration shows configured or missing, and the last success or error, for each provider. Key values are never displayed.
10. Microsoft Sentinel, Microsoft Defender, CrowdStrike, WatchGuard, Palo Alto, and Fortinet exports.
11. Daily Teams brief at 08:00 Asia/Kuwait.
12. Streamlit executive dashboard. Sidebar filters (date range, brand, application, country, industry, severity, source, KEV-only, search) are applied in the API and shared by every widget. The page refreshes on `DASHBOARD_REFRESH_MINUTES` (default 5).
13. Explainable risk scores, including endpoint exposure for inventory applications.
14. Searchable indicator history.
15. Actor tracking with ATT&CK technique labels.
16. Analyst chat. It answers the operational questions below from the database. A message that contains article URLs and asks for IOCs or a report returns an Excel workbook. An external model is used only after an administrator turns on "Allow sending platform data to an external LLM provider" and a provider key is set. Otherwise the same questions use the built-in patterns.

## Layout

```
app/                 FastAPI, collectors, scoring, exports
frontend/            Streamlit dashboard
scripts/             Database init, inventory import, one-shot jobs, scheduler
config/              Must-watch application list
deploy/cron          Cron example, every 4 hours
deploy/windows       Task Scheduler registration, every 4 hours
docs/DATABASE.md     Table reference
docs/RUNBOOK.md      Start, stop, stale collection, backups
docs/DARKWEB_AND_TOR.md
                     Legal and policy checks before enabling sources or Tor
tests/               Unit and API tests
docker-compose.yml   PostgreSQL, Redis, API, scheduler, dashboard, Tor proxy
```

The inventory CSV belongs at `data/inputs/app-inventory.csv`. That directory is gitignored. Compose mounts it read-only into the API and scheduler at `/app/data/inputs`.

## Quick start

See [SETUP.md](SETUP.md) for a first checkout on a new machine, [INSTALLATION.md](INSTALLATION.md) for Windows and Linux setup, and [DEPLOYMENT.md](DEPLOYMENT.md) for production.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
New-Item -ItemType Directory -Force data\inputs
Copy-Item path\to\app-inventory.csv data\inputs\app-inventory.csv
python scripts\init_db.py
python scripts\import_inventory.py data\inputs\app-inventory.csv
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
streamlit run frontend\streamlit_app.py
```

Open `http://127.0.0.1:8501`. The administrator email is `ADMIN_EMAIL`. If `ADMIN_PASSWORD` is empty in development, the generated password is written to `data\initial_admin_password.txt`.

With Docker Desktop running:

```powershell
docker compose up -d --build
docker compose exec api python scripts/import_inventory.py /app/data/inputs/app-inventory.csv
```

Compose sets `ENV=production` and `SEED_DEMO=false` on the API and scheduler. Production requires a `SECRET_KEY` of at least 24 characters and an `ADMIN_PASSWORD` of at least 12 characters. Leave provider keys empty until the owner adds them on their own machine. The dashboard is `http://127.0.0.1:8501` and the API is `http://127.0.0.1:8000`.

With `SEED_DEMO=true` (the development default) the dashboard contains labeled sample records so the chat questions return answers before the first live collection. Sample rows are excluded from blocklist exports unless a non-production request explicitly includes them.

## Inventory

The import is safe to run again. It decodes HTML entities, normalizes vendor spellings, merges duplicate product rows, and strips version tokens into a product family (`Java 8` becomes `Java`). Categories include endpoint security, remote access, browser, runtime, office productivity, database, OS package, runtime redistributable, and other.

`INVENTORY_MONITOR_TOP_N` (default 500) marks the largest products monitored. `config/must_watch.yaml` also marks remote access, VPN, browsers, Java, Microsoft 365, and the other listed products monitored regardless of endpoint count. OS packages with fewer than 10 endpoints, and single-endpoint rows with no vendor, are ignored. An analyst can promote, demote, or mute a row. A mute survives the next import.

Matching uses a CPE vendor and product when the NVD CPE dictionary returns a high-confidence hit. Otherwise it uses the normalized name, vendor, and aliases with word boundaries, so Java does not match JavaScript. Keyword and CPE hits stay lower confidence because the inventory has no version strings. Risk weights CVSS, KEV, exploitation reporting, endpoint count, and criticality.

`python scripts/import_inventory.py --offline` reloads the CSV and matches against CVEs already stored. Without `--offline` it also queries NVD, limited by `INVENTORY_CPE_LOOKUP_LIMIT`.

## Roles

| Role | Access |
| --- | --- |
| executive | Dashboard, chat, PDF, Excel, JSON |
| viewer | Dashboard and chat |
| analyst | Above, plus collection jobs, ingest, brand edits, application tier changes, and blocklist exports |
| admin | Above, plus users, API keys, provider status, disclosure sources, and the audit log |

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
- Build an IOC report from one or more article URLs

A URL report fetches each article with a timeout and a size cap. If the site blocks the fetch, stored RSS text is used. If both fail, the chat asks for the article text. Indicators are defanged. Private addresses and the article's own site are dropped. The workbook has Summary, IOCs, CVEs, Phishing, and Actors sheets. Credential answers are exposure counts and corporate domains. They never return a password.

## Tests

```powershell
pytest
```

# Production deployment

Run the API, the scheduler, PostgreSQL, and Redis as separate processes. Keep `ENV=production` and `SEED_DEMO=false`. Sample rows are hidden in production even if they already exist in a copied database, and they cannot be added to blocklists.

The four-hour cycle runs only while the scheduler process is up. A sleeping laptop does not collect. Use an always-on host, and see docs/RUNBOOK.md for a stale collection. `scripts/backup_db.py` is the nightly `pg_dump`.

## Secrets

Generate values on the server. Do not commit `.env`.

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Required in production:

- `SECRET_KEY` of at least 24 characters, not a placeholder.
- `ADMIN_PASSWORD` of at least 12 characters on the first boot, when no user exists yet.
- `POSTGRES_PASSWORD` for Docker Compose.
- Provider keys and `TEAMS_WEBHOOK_URL` only if those integrations are in use.

`python scripts/check_config.py` exits non-zero in production when the secret or demo flag is wrong. The API refuses to start in that state.

Files written under `data/initial_admin_password.txt` and `data/initial_api_key.txt` are one-time secrets. Move them into a password manager and delete the files. Restrict the `data/` and `logs/` directories to the service account.

The initial API key is hashed with the server secret. Rotating `SECRET_KEY` invalidates API keys and user sessions. Users sign in again. Issue new API keys after a rotation.

## Docker Compose

1. Copy `.env.example` to `.env` and set `SECRET_KEY`, `ADMIN_PASSWORD`, and `POSTGRES_PASSWORD`.
2. Set `SEED_DEMO=false`. Compose also forces `ENV=production` and `SEED_DEMO=false` on the API and scheduler.
3. Start the stack:

```bash
docker compose up -d --build
```

Published ports:

- API `8000`
- Dashboard `8501`
- PostgreSQL and Redis stay on the compose network

The API health check is `GET /health`. The scheduler waits until that check passes, then waits a few minutes before the first interval job so a restart does not stampede public feeds. The Teams brief uses the `Asia/Kuwait` clock at 08:00 unless `TEAMS_SUMMARY_HOUR` and `TEAMS_SUMMARY_MINUTE` change.

Interactive API docs are disabled when `ENV=production`.

## Single host without Docker

Use PostgreSQL and a systemd unit or Windows services for:

- `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
- `python scripts/run_scheduler.py`
- `streamlit run frontend/streamlit_app.py --server.address 127.0.0.1 --server.port 8501`

Put TLS in front of the API and the dashboard. The application sets `X-Frame-Options`, `nosniff`, and `no-store`, and it rate-limits each source address to 180 requests a minute. Login failures lock an email for 15 minutes after 8 bad passwords. These controls are not a substitute for a network policy.

Run one API process. The in-process rate limit is not shared across workers. Redis is shared for cache, not for that request limit.

Back up PostgreSQL with `pg_dump` on a schedule. SQLite is a single-node fallback and is not the production target. The compose file stores PostgreSQL in the `pgdata` volume and exported briefs in `tipdata`.

## Enrichment and outbound calls

Enrichment sends only routable indicators that were already collected, and only to providers whose keys are configured. Requests retry on transport errors and on HTTP 429 or 5xx, up to three times. Each provider has its own client-side rate limit. Successful payloads are stored in `enrichments` until `ENRICHMENT_TTL_HOURS` (default 24) and mirrored in Redis when `REDIS_URL` is set.

Shodan and VirusTotal calls are lookups of indicators the platform already holds. The product does not submit URLs for detonation and does not query exploit kits.

NVD is polled by `lastModStartDate` since the previous successful run, with the API key when `NVD_API_KEY` is set and on the public rate limit when it is empty. A rejected key is recorded and is not stripped for a silent retry. Results stay filtered to CVSS 8+ or watched vendors. The CISA KEV catalog is diffed by catalog version. KEV `requiredAction` text is stored as mitigation. Collection runs every `COLLECT_INTERVAL_HOURS` (default 4).

## Dark-web scope

`DARKWEB_SCOPE=focused` keeps ransomware.live claims that match a monitored brand, a MENA country, or a priority industry (retail, hospitality, food, pharmacy, fashion, leisure, beauty). `all` keeps the recent public list. In both modes:

- `.onion` claim URLs are discarded.
- The public `ransomware.live` page is stored as the reference.
- Descriptions are redacted and truncated.
- `verified` stays false.
- The dashboard states that a claim is not a confirmed breach.

Analysts can post an approved observation to `POST /api/v1/darkweb/ingest`. The body is redacted. Fields named like passwords are ignored by the scrubber, and combo-list lines are replaced before storage.

## Exports

| Endpoint | File | Enforcement default |
| --- | --- | --- |
| `/api/v1/exports/sentinel` | Sentinel watchlist CSV with SearchKey, IOCType, IOCValue, ThreatActor, Source, DateAdded | Import into a watchlist. It does not create analytic rules. |
| `/api/v1/exports/defender` | Defender custom-indicator CSV | `Action` is `Alert`. `RecommendedAction` is guidance. |
| `/api/v1/exports/crowdstrike` | CrowdStrike CSV | `action` is `detect`. |
| `/api/v1/exports/watchguard` | CSV | Comment says to review first. |
| `/api/v1/exports/paloalto` | Zip of IP, domain, and URL lists | One indicator per line. Do not bind the list to a block rule until it is reviewed. |
| `/api/v1/exports/fortinet` | Text list | Header comment included. |
| `/api/v1/exports/pdf` | Executive brief | Narrative plus tables. |
| `/api/v1/exports/excel` | Workbook | Summary, CVEs, phishing, dark web, indicators. |
| `/api/v1/exports/json` | JSON package | Same facts as the API. |

Every download sets `X-TIP-Advisory: review-before-enforcement`.

`since=today` uses the start of the current day in `TIMEZONE` (default `Asia/Kuwait`).

## Teams

The daily card includes the executive summary, critical CVEs, brand scores, actor names, dark-web alerts, and new phishing watches. If Azure OpenAI or OpenAI is configured, the paragraph is written from those counts only. If the model is unavailable, a fixed paragraph built from the same counts is used. The model is not allowed to add victims or CVEs.

## Upgrades

1. Pull the new code.
2. Install `requirements.txt` into the same virtual environment.
3. Restart the API. `create_all` adds missing tables. It does not delete columns. Review `docs/DATABASE.md` before a destructive change.
4. Restart the scheduler.
5. Run `pytest` on a staging copy first.

## Logging

Logs rotate at 5 MB with five backups in `logs/tip.log`. Request logs must not include `Authorization` or API keys. The HTTP client redacts `key=` and `apiKey=` query values before it writes a retry line.

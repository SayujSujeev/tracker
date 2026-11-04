# Installation

Requires Python 3.12 or newer. PostgreSQL 16 is recommended for a shared deployment. SQLite is created automatically when `DATABASE_URL` is empty.

## Windows

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env`:

- Set `SECRET_KEY` to a long random string before any shared use.
- Set `ADMIN_EMAIL`.
- Set `ADMIN_PASSWORD` to at least 12 characters, or leave it empty in development and read `data\initial_admin_password.txt` after the next command.
- Leave `SEED_DEMO=true` for a walkthrough. Set it to `false` when you only want collected data.

```powershell
python scripts\init_db.py
python scripts\check_config.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Second terminal, with the same virtual environment:

```powershell
streamlit run frontend\streamlit_app.py
```

Sign in at `http://127.0.0.1:8501`. API docs, when `ENV` is not `production`, are at `http://127.0.0.1:8000/docs`.

Run the test suite:

```powershell
pytest
```

### Hourly collection on Windows

Start the built-in scheduler:

```powershell
python scripts\run_scheduler.py
```

Or register Task Scheduler jobs:

```powershell
powershell -ExecutionPolicy Bypass -File deploy\windows\register-tasks.ps1
```

The tasks call `scripts\job.py`. Run the scheduler **or** Task Scheduler for a given job, not both.

Useful one-shot commands:

```powershell
python scripts\job.py news
python scripts\job.py kev
python scripts\job.py darkweb
python scripts\job.py phishing
python scripts\job.py teams_summary
```

## Linux

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python scripts/init_db.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Dashboard:

```bash
streamlit run frontend/streamlit_app.py
```

Cron examples live in `deploy/cron/tip.cron`. Install them only if you are not running `scripts/run_scheduler.py`.

## Optional services

| Variable | Effect when set |
| --- | --- |
| `DATABASE_URL` | PostgreSQL URL. `postgresql://` is rewritten to the psycopg driver. |
| `REDIS_URL` | Caches dashboard summaries and enrichment payloads. Memory is used when Redis is down. |
| `NVD_API_KEY` | Raises the NVD request budget. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY` | Enable enrichment. Missing keys are skipped. |
| `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_KEY`, `AZURE_OPENAI_DEPLOYMENT` | Optional executive wording. Answers still come from the database. |
| `OPENAI_API_KEY` | Used only when Azure OpenAI is not configured. |
| `TEAMS_WEBHOOK_URL` | Posts the 08:00 brief. Without it, the brief is saved to `data/exports/teams-latest.json`. |

## Regional feeds

CERT-EU, the UAE Cyber Security Council, Saudi NCA, and Qatar CERT are present as disabled feeds until an official URL is saved in Administration. The other news and vendor feeds are enabled and record a per-feed error if a publisher changes an address. One failed feed does not stop the hourly job.

## First live collection

Sample data is enough to click through the product. Live records appear after:

1. `python scripts/job.py news`
2. `python scripts/job.py kev`
3. `python scripts/job.py cve`
4. `python scripts/job.py darkweb`
5. `python scripts/job.py phishing`
6. `python scripts/job.py risk_refresh`

Enrichment runs with `python scripts/job.py enrich` and does nothing useful until at least one provider key is set.

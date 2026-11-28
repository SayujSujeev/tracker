# Setup for a new machine

Clone the repository. Do not copy someone else's project folder. The clone contains the application and leaves out local secrets, the database, and generated files.

Repository: https://github.com/SayujSujeev/tracker

Requires Python 3.12 or newer.

## What GitHub does not include

These `.gitignore` rules stay on the machine that created them:

| Pattern | Kept off GitHub |
| --- | --- |
| `.env` | Local secrets and API keys |
| `data/inputs/` | Inventory CSV and XLSX |
| `*.bak` | Backup copies |
| `*.zip` | Local archives |
| `.venv/`, `venv/` | Python virtual environment |
| `__pycache__/`, `*.py[cod]` | Compiled Python files |
| `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/` | Test and linter caches |
| `*.egg-info/` | Package build metadata |
| `.idea/`, `.vscode/` | Editor settings |
| `data/*` except `data/.gitkeep` | Database, generated password, API key, exports |
| `logs/*` except `logs/.gitkeep` | Log files |
| `*.db`, `*.sqlite3` | SQLite databases |
| `.streamlit/secrets.toml` | Streamlit secrets |
| `initial_admin_password.txt`, `initial_api_key.txt` | One-time credentials |

A new checkout creates its own administrator password and an empty database. It does not receive another machine's login or database.

## Windows

```powershell
git clone https://github.com/SayujSujeev/tracker.git
cd tracker
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env`:

- Set `SECRET_KEY` to a long random string.
- Set `ADMIN_EMAIL`.
- Leave `ADMIN_PASSWORD` empty for the first local run, or set a password of at least 12 characters.
- Leave `SEED_DEMO=true` to load the labeled sample walkthrough.

```powershell
python scripts\init_db.py
python scripts\check_config.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Second terminal, with the same virtual environment:

```powershell
streamlit run frontend\streamlit_app.py
```

Open http://127.0.0.1:8501. When `ADMIN_PASSWORD` is empty, the generated password is written once to `data\initial_admin_password.txt`. API docs are at http://127.0.0.1:8000/docs while `ENV` is not `production`.

Run the tests:

```powershell
pytest
```

## Linux

```bash
git clone https://github.com/SayujSujeev/tracker.git
cd tracker
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python scripts/init_db.py
python scripts/check_config.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Dashboard, in a second terminal:

```bash
streamlit run frontend/streamlit_app.py
```

## Optional services

| Variable | Effect when set |
| --- | --- |
| `DATABASE_URL` | PostgreSQL URL. `postgresql://` is rewritten to the psycopg driver. SQLite is used when this is empty. |
| `REDIS_URL` | Caches dashboard summaries and enrichment payloads. Memory is used when Redis is down. |
| `NVD_API_KEY` | Raises the NVD request budget. |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `SHODAN_API_KEY` | Enable enrichment. Missing keys are skipped. |
| `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_KEY`, `AZURE_OPENAI_DEPLOYMENT` | Optional executive wording. Answers still come from the database. |
| `OPENAI_API_KEY` | Used only when Azure OpenAI is not configured. |
| `TEAMS_WEBHOOK_URL` | Posts the 08:00 brief. Without it, the brief is saved to `data/exports/teams-latest.json`. |

SQLite is enough for a local walkthrough. PostgreSQL, Redis, and the production checklist are in [DEPLOYMENT.md](DEPLOYMENT.md). The full install notes are in [INSTALLATION.md](INSTALLATION.md).

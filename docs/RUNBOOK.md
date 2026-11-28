# Runbook

The scheduler only collects while its process is running. A sleeping laptop stops the 4-hour cycle. Production needs an always-on host (the Compose `scheduler` service, cron, or Windows Task Scheduler — one of them, not all three).

## Start and stop

```powershell
docker compose up -d --build
docker compose ps
docker compose logs scheduler --tail 50
docker compose stop
```

The API is `http://127.0.0.1:8000` and the dashboard is `http://127.0.0.1:8501`.

`COLLECT_INTERVAL_HOURS` defaults to 4. `COLLECT_INTERVAL_MINUTES` overrides it when it is greater than zero, which is only for a short test.

## When collection looks stale

Every page shows a warning when news, CVE, and KEV have not all succeeded within twice the interval.

1. Open Collection jobs and read the last status, the error text, and the item counts.
2. If a run says another run is in progress after a crash, restart the API and the scheduler. Each one clears locks owned by its own dead process. A lock also expires when its heartbeat stops.
3. Use Run now. The button returns immediately and the page polls the run.
4. On scheduler start, a cycle runs by itself when the last success is older than the interval.
5. Check Administration for a rejected NVD key. A 401 or 403 is shown as rejected and is not retried without the key.
6. Threat news lists feed health. A feed that is not a valid RSS document is marked error and does not stop the other feeds.

## Backups

`scripts/backup_db.py` writes a `pg_dump` file under `data/backups`. Schedule it nightly on the database host. Restoring is `psql` against an empty database, then `docker compose up -d`. Do not commit the dump.

## Keys

Leave provider keys empty in git. The owner fills `.env` on the machine that runs the stack. The platform still runs, more slowly, with no NVD key and no language-model key. NVD without a key uses the public rate limit. Chat uses the built-in question patterns until an administrator turns on "Allow sending platform data to an external LLM provider".

"""Isolated SQLite database for API tests. Environment is set before the app is imported."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="tip-test-"))
(_TMP / "data").mkdir()
(_TMP / "logs").mkdir()
os.environ["ENV"] = "test"
os.environ["DATABASE_URL"] = "sqlite:///" + (_TMP / "test.db").as_posix()
os.environ["SECRET_KEY"] = "test-secret-key-for-unit-tests"
os.environ["ADMIN_EMAIL"] = "admin@test.local"
os.environ["ADMIN_PASSWORD"] = "TestPassword!234"
os.environ["ADMIN_NAME"] = "Test Admin"
os.environ["SEED_DEMO"] = "true"
os.environ["DATA_DIR"] = str(_TMP / "data")
os.environ["LOG_DIR"] = str(_TMP / "logs")
os.environ["REDIS_URL"] = ""
os.environ["OPENAI_API_KEY"] = ""
os.environ["AZURE_OPENAI_KEY"] = ""
os.environ["AZURE_OPENAI_ENDPOINT"] = ""
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["ABUSEIPDB_API_KEY"] = ""
os.environ["OTX_API_KEY"] = ""
os.environ["GREYNOISE_API_KEY"] = ""
os.environ["SHODAN_API_KEY"] = ""
os.environ["TEAMS_WEBHOOK_URL"] = ""
os.environ["NVD_API_KEY"] = ""
os.environ["LOOKALIKE_LIVE_CHECKS"] = "false"
os.environ["TOR_ENABLED"] = "false"
os.environ["COLLECT_INTERVAL_HOURS"] = "4"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def admin_headers(client: TestClient):
    response = client.post("/api/v1/auth/login", json={"email": "admin@test.local", "password": "TestPassword!234"})
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

"""Call the API the dashboard uses. Fail on any 5xx.

Run against a started platform:

    python scripts/smoke_test.py
"""

from __future__ import annotations

import os
import sys

import httpx

BASE = os.environ.get("TIP_API_URL", "http://127.0.0.1:8000")
EMAIL = os.environ.get("ADMIN_EMAIL", "admin@alshaya.com")
PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


def main() -> int:
    if not PASSWORD:
        print("ADMIN_PASSWORD is empty. Set it before the smoke test.")
        return 2
    with httpx.Client(base_url=BASE, timeout=60) as client:
        health = client.get("/health")
        health.raise_for_status()
        login = client.post("/api/v1/auth/login", json={"email": EMAIL, "password": PASSWORD})
        if login.status_code >= 500:
            print(login.text)
            return 1
        login.raise_for_status()
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        paths = [
            "/health/collection",
            "/api/v1/dashboard/summary?window=7d",
            "/api/v1/articles?window=7d",
            "/api/v1/iocs?window=7d",
            "/api/v1/cves?window=30d",
            "/api/v1/cves?window=30d&cve_view=published",
            "/api/v1/cves?window=30d&cve_view=updated",
            "/api/v1/brands",
            "/api/v1/darkweb?window=30d",
            "/api/v1/phishing?window=30d",
            "/api/v1/actors",
            "/api/v1/applications",
            "/api/v1/jobs",
            "/api/v1/alerts",
            "/api/v1/feeds",
            "/api/v1/filters/options",
            "/api/v1/incidents?window=30d",
            "/api/v1/sources",
            "/api/v1/providers/status",
            "/api/v1/settings/llm",
            "/api/v1/audit",
            "/api/v1/applications/import-report",
            "/api/v1/applications/template",
            "/api/v1/search?q=zoom",
        ]
        failed = False
        for path in paths:
            try:
                response = client.get(path, headers=headers)
            except httpx.HTTPError as exc:
                print(f"FAIL {path} {type(exc).__name__}")
                failed = True
                continue
            if response.status_code >= 500 or "Traceback" in response.text:
                print(f"FAIL {path} {response.status_code}")
                failed = True
            else:
                print(f"OK {path} {response.status_code}")
        cves = client.get("/api/v1/cves?window=30d", headers=headers)
        if cves.status_code == 200:
            for item in cves.json().get("items") or []:
                modified = item.get("last_modified") or item.get("published") or item.get("kev_date_added")
                if not modified:
                    print(f"FAIL cve {item.get('cve_id')} has no freshness timestamp")
                    failed = True
        if failed:
            return 1
    print("Smoke test passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

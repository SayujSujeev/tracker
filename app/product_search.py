"""Live NVD product lookup. Results are cached. CPE strings come from the dictionary, not from this file."""

from __future__ import annotations

from urllib.parse import urlencode

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cache import cache
from app.config import settings
from app.http import UpstreamError, fetch_json
from app.inventory import find_application
from app.ratelimit import nvd_limiter
from app.timeutil import iso, utcnow

NVD_CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
NVD_CVE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _headers() -> dict:
    if settings.nvd_api_key.strip():
        return {"apiKey": settings.nvd_api_key.strip()}
    return {}


def alias_for(text: str) -> dict | None:
    from pathlib import Path

    import yaml

    from app.config import ROOT

    path = Path(ROOT) / "config" / "product_aliases.yaml"
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    folded = (text or "").strip().casefold()
    for key, item in (payload.get("aliases") or {}).items():
        names = [key, item.get("label", ""), *(item.get("applications") or [])]
        if folded in {name.casefold() for name in names if name}:
            return item
    return None


def dictionary_matches(query: str, *, limit: int = 15) -> dict:
    key = f"cpe-dict:{query.casefold()}"
    cached = cache.get_json(key)
    if isinstance(cached, dict):
        return cached
    try:
        payload = fetch_json(
            f"{NVD_CPE}?{urlencode({'keywordSearch': query, 'resultsPerPage': limit})}",
            headers=_headers(),
            limiter=nvd_limiter(),
            max_bytes=2_000_000,
        )
    except UpstreamError as exc:
        rejected = exc.status in {401, 403}
        return {"products": [], "error": "NVD rejected the API key" if rejected else str(exc), "rejected": rejected, "as_of": iso(utcnow())}
    except Exception as exc:
        return {"products": [], "error": f"NVD lookup failed: {exc}"[:300], "rejected": False, "as_of": iso(utcnow())}
    products = []
    for item in payload.get("products") or []:
        cpe = ((item.get("cpe") or {}).get("cpeName")) or ""
        parts = cpe.split(":")
        if len(parts) < 5:
            continue
        products.append({"cpe": cpe, "vendor": parts[3], "product": parts[4].replace("_", " "), "title": ((item.get("cpe") or {}).get("titles") or [{}])[0].get("title", "")})
    body = {"products": products, "error": "", "rejected": False, "as_of": iso(utcnow()), "source": "nvd-cpe-dictionary"}
    cache.set_json(key, body, 24 * 3600)
    return body


def search_product(db: Session, query: str, *, version: str = "") -> dict:
    text = (query or "").strip()
    inventoried = find_application(db, text)
    alias = alias_for(text)
    looked = dictionary_matches(alias.get("label") if alias else text)
    cves = []
    if not looked.get("error"):
        keyword = text if not alias or not alias.get("vendor_wide") else alias.get("vendor") or text
        try:
            payload = fetch_json(
                f"{NVD_CVE}?{urlencode({'keywordSearch': keyword, 'resultsPerPage': 20})}",
                headers=_headers(),
                limiter=nvd_limiter(),
                max_bytes=4_000_000,
            )
            for item in payload.get("vulnerabilities") or []:
                cve = item.get("cve") or {}
                cves.append(
                    {
                        "cve_id": cve.get("id"),
                        "published": cve.get("published"),
                        "last_modified": cve.get("lastModified"),
                        "description": next((row.get("value") for row in (cve.get("descriptions") or []) if row.get("lang") == "en"), "")[:240],
                    }
                )
        except UpstreamError as exc:
            looked["error"] = "NVD rejected the API key" if exc.status in {401, 403} else str(exc)
            looked["rejected"] = exc.status in {401, 403}
        except Exception as exc:
            looked["error"] = str(exc)[:300]
    cves.sort(key=lambda item: item.get("last_modified") or "", reverse=True)
    return {
        "query": text,
        "version": version,
        "inventory_application": None
        if inventoried is None
        else {"id": inventoried.id, "name": inventoried.name, "vendor": inventoried.vendor},
        "alias": alias,
        "products": looked.get("products") or [],
        "cves": cves,
        "error": looked.get("error") or "",
        "rejected": bool(looked.get("rejected")),
        "as_of": looked.get("as_of") or iso(utcnow()),
        "key_configured": bool(settings.nvd_api_key.strip()),
    }


def monitored_names(db: Session) -> list[str]:
    from app.models import Application

    return [row.name for row in db.scalars(select(Application).where(Application.active.is_(True)).limit(20)).all()]

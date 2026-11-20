"""Optional reputation lookups. Non-routable addresses are never sent to third parties."""

from __future__ import annotations

import base64
import logging
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cache import cache
from app.config import settings
from app.extractor import is_global_ip
from app.http import UpstreamError, fetch_json
from app.provider_status import configured, log_skip, note_exception, record
from app.indicators import HASH_TYPES
from app.models import Enrichment, IOC
from app.ratelimit import ABUSE_LIMITER, GREYNOISE_LIMITER, OTX_LIMITER, SHODAN_LIMITER, VT_LIMITER
from app.risk import band
from app.timeutil import utcnow

logger = logging.getLogger(__name__)


def _compact(**kwargs) -> dict:
    return {key: value for key, value in kwargs.items() if value not in (None, "", [], {})}


def _vt(ioc: IOC) -> dict | None:
    if not settings.virustotal_api_key:
        return None
    headers = {"x-apikey": settings.virustotal_api_key}
    if ioc.ioc_type in {"ipv4", "ipv6"}:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc.normalized}"
    elif ioc.ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc.normalized}"
    elif ioc.ioc_type in HASH_TYPES:
        url = f"https://www.virustotal.com/api/v3/files/{ioc.normalized}"
    elif ioc.ioc_type == "url":
        identifier = base64.urlsafe_b64encode(ioc.normalized.encode()).decode().strip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{identifier}"
    else:
        return None
    payload = fetch_json(url, headers=headers, limiter=VT_LIMITER, max_bytes=1_000_000)
    attributes = (payload.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    return _compact(
        malicious=int(stats.get("malicious") or 0),
        suspicious=int(stats.get("suspicious") or 0),
        country=attributes.get("country"),
        asn=str(attributes.get("asn") or ""),
        registrar=attributes.get("registrar"),
        link=f"https://www.virustotal.com/gui/search/{ioc.normalized}",
    )


def _abuse(ioc: IOC) -> dict | None:
    if not settings.abuseipdb_api_key or ioc.ioc_type not in {"ipv4", "ipv6"}:
        return None
    payload = fetch_json(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ioc.normalized}&maxAgeInDays=90",
        headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
        limiter=ABUSE_LIMITER,
    )
    data = payload.get("data") or {}
    return _compact(
        confidence=int(data.get("abuseConfidenceScore") or 0),
        country=data.get("countryCode"),
        isp=data.get("isp"),
        usage=data.get("usageType"),
        reports=int(data.get("totalReports") or 0),
    )


def _otx(ioc: IOC) -> dict | None:
    if not settings.otx_api_key:
        return None
    kind = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "hostname": "hostname"}.get(ioc.ioc_type)
    if ioc.ioc_type in HASH_TYPES:
        kind = "file"
    if ioc.ioc_type == "url":
        kind = "url"
    if not kind:
        return None
    headers = {"X-OTX-API-KEY": settings.otx_api_key}
    general = fetch_json(
        f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ioc.normalized}/general",
        headers=headers,
        limiter=OTX_LIMITER,
        max_bytes=1_000_000,
    )
    pulses = general.get("pulse_info") or {}
    passive = []
    if ioc.ioc_type == "domain":
        try:
            dns = fetch_json(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc.normalized}/passive_dns",
                headers=headers,
                limiter=OTX_LIMITER,
                max_bytes=1_000_000,
            )
            for row in (dns.get("passive_dns") or [])[:10]:
                hostname = row.get("hostname")
                if hostname:
                    passive.append(hostname)
        except Exception:
            logger.info("OTX passive DNS unavailable for %s", ioc.normalized)
    return _compact(
        pulses=int(pulses.get("count") or 0),
        country=(general.get("country_code") or general.get("country_name") or ""),
        asn=str(general.get("asn") or ""),
        passive_dns=passive,
    )


def _greynoise(ioc: IOC) -> dict | None:
    if not settings.greynoise_api_key or ioc.ioc_type not in {"ipv4", "ipv6"}:
        return None
    payload = fetch_json(
        f"https://api.greynoise.io/v3/community/{ioc.normalized}",
        headers={"key": settings.greynoise_api_key},
        limiter=GREYNOISE_LIMITER,
    )
    return _compact(
        classification=payload.get("classification"),
        name=payload.get("name"),
        noise=payload.get("noise"),
        riot=payload.get("riot"),
    )


def _shodan(ioc: IOC) -> dict | None:
    if not settings.shodan_api_key or ioc.ioc_type not in {"ipv4", "ipv6"}:
        return None
    payload = fetch_json(
        f"https://api.shodan.io/shodan/host/{ioc.normalized}?key={settings.shodan_api_key}",
        limiter=SHODAN_LIMITER,
        max_bytes=1_000_000,
    )
    return _compact(
        country=payload.get("country_code"),
        org=payload.get("org"),
        isp=payload.get("isp"),
        asn=payload.get("asn"),
        ports=(payload.get("ports") or [])[:20],
    )


PROVIDERS = {
    "virustotal": _vt,
    "abuseipdb": _abuse,
    "otx": _otx,
    "greynoise": _greynoise,
    "shodan": _shodan,
}


def _eligible(ioc: IOC) -> bool:
    if ioc.demo:
        return False
    if ioc.ioc_type in {"ipv4", "ipv6"}:
        return is_global_ip(ioc.normalized)
    return ioc.ioc_type in {"domain", "url", *HASH_TYPES}


def _apply_reputation(ioc: IOC, results: dict) -> None:
    malicious = 0
    confidence = 0
    country = ""
    for payload in results.values():
        malicious = max(malicious, int(payload.get("malicious") or 0))
        confidence = max(confidence, int(payload.get("confidence") or 0))
        if not country and payload.get("country"):
            country = str(payload["country"])
    if malicious >= 5 or confidence >= 90:
        ioc.severity = max(ioc.severity, 85)
    elif malicious >= 1 or confidence >= 50:
        ioc.severity = max(ioc.severity, 60)
    ioc.risk_level = band(ioc.severity)
    if country:
        from app.tagging import canonical_country, pack, unpack

        name = canonical_country(country) or country
        values = unpack(ioc.countries_text)
        if name not in values:
            values.append(name)
        ioc.countries_text = pack(values)


def enrich_ioc(db: Session, ioc: IOC) -> dict:
    if not _eligible(ioc):
        return {"status": "skipped", "reason": "Indicator is not sent to external services"}
    now = utcnow()
    results = {}
    for name, caller in PROVIDERS.items():
        cached = cache.get_json(f"enr:{name}:{ioc.id}")
        if cached:
            results[name] = cached
            continue
        current = db.scalar(
            select(Enrichment).where(Enrichment.ioc_id == ioc.id, Enrichment.provider == name, Enrichment.expires_at > now)
        )
        if current:
            results[name] = current.payload
            cache.set_json(f"enr:{name}:{ioc.id}", current.payload, settings.enrichment_ttl_hours * 3600)
            continue
        if not configured(name):
            log_skip(name)
            record(db, name, status="not_configured", detail="No API key configured")
            continue
        try:
            payload = caller(ioc)
        except UpstreamError as exc:
            note_exception(db, name, exc)
            payload = {"error": str(exc), "rejected": exc.status in {401, 403}}
        except Exception as exc:
            logger.info("Enrichment %s failed for %s: %s", name, ioc.normalized, type(exc).__name__)
            note_exception(db, name, exc)
            payload = {"error": "lookup failed"}
        if payload is None:
            continue
        if "error" not in payload:
            record(db, name, status="ok", success=True)
        results[name] = payload
        row = db.scalar(select(Enrichment).where(Enrichment.ioc_id == ioc.id, Enrichment.provider == name))
        if row is None:
            row = Enrichment(ioc_id=ioc.id, provider=name, payload=payload, fetched_at=now, expires_at=now)
            db.add(row)
        row.payload = payload
        row.fetched_at = now
        row.expires_at = now + timedelta(hours=settings.enrichment_ttl_hours)
        cache.set_json(f"enr:{name}:{ioc.id}", payload, settings.enrichment_ttl_hours * 3600)
    if not results:
        return {"status": "unconfigured", "providers": []}
    _apply_reputation(ioc, {key: value for key, value in results.items() if "error" not in value})
    return {"status": "ok", "providers": results}


def enrich_pending(db: Session, limit: int = 15) -> dict:
    rows = db.scalars(select(IOC).where(IOC.demo.is_(False)).order_by(IOC.last_seen.desc()).limit(100)).all()
    done = 0
    for ioc in rows:
        if not _eligible(ioc):
            continue
        fresh = db.scalar(select(Enrichment).where(Enrichment.ioc_id == ioc.id, Enrichment.expires_at > utcnow()))
        if fresh:
            continue
        enrich_ioc(db, ioc)
        done += 1
        if done >= limit:
            break
    configured = [
        name
        for name, key in {
            "virustotal": settings.virustotal_api_key,
            "abuseipdb": settings.abuseipdb_api_key,
            "otx": settings.otx_api_key,
            "greynoise": settings.greynoise_api_key,
            "shodan": settings.shodan_api_key,
        }.items()
        if key
    ]
    return {"enriched": done, "configured_providers": configured}

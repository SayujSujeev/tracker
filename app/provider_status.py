"""Provider configuration status. Key values are never stored or returned."""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.http import UpstreamError
from app.models import ProviderHealth
from app.timeutil import iso, utcnow

logger = logging.getLogger(__name__)

PROVIDER_FIELDS = {
    "nvd": "nvd_api_key",
    "virustotal": "virustotal_api_key",
    "otx": "otx_api_key",
    "abuseipdb": "abuseipdb_api_key",
    "greynoise": "greynoise_api_key",
    "shodan": "shodan_api_key",
}

_LOGGED: set[str] = set()


def configured(provider: str) -> bool:
    field = PROVIDER_FIELDS.get(provider, "")
    return bool(str(getattr(settings, field, "") or "").strip())


def log_skip(provider: str) -> None:
    if provider in _LOGGED:
        return
    _LOGGED.add(provider)
    if provider == "nvd":
        logger.info("NVD API key is not configured. NVD calls continue on the public rate limit.")
        return
    logger.info("Provider %s is not configured; skipping", provider)


def _row(db: Session, provider: str) -> ProviderHealth:
    row = db.scalar(select(ProviderHealth).where(ProviderHealth.provider == provider))
    if row is None:
        row = ProviderHealth(provider=provider, status="not_configured", configured=False)
        db.add(row)
        db.flush()
    return row


def record(
    db: Session,
    provider: str,
    *,
    status: str,
    detail: str = "",
    http_status: int | None = None,
    success: bool = False,
) -> None:
    row = _row(db, provider)
    row.configured = configured(provider)
    row.last_checked_at = utcnow()
    safe_detail = (detail or "")[:500]
    if success:
        row.last_success_at = utcnow()
        row.http_status = None
        if row.configured:
            row.status = "ok"
            row.detail = ""
        else:
            row.status = "not_configured"
            row.detail = safe_detail or "Completed without an API key"
        return
    if http_status in {401, 403} or status == "rejected":
        row.status = "rejected"
        row.http_status = http_status
        row.detail = safe_detail or f"HTTP {http_status}"
        row.last_error_at = utcnow()
        logger.info("Provider %s rejected the configured key (HTTP %s)", provider, http_status or status)
        return
    if not row.configured:
        row.status = "not_configured"
        row.detail = safe_detail or "No API key configured"
        row.http_status = None
        return
    row.status = status or "error"
    row.detail = safe_detail
    row.http_status = http_status
    row.last_error_at = utcnow()


def note_exception(db: Session, provider: str, exc: Exception) -> None:
    if isinstance(exc, UpstreamError) and exc.status in {401, 403}:
        record(db, provider, status="rejected", detail=str(exc), http_status=exc.status)
        return
    status = getattr(exc, "status", None)
    record(db, provider, status="error", detail=str(exc)[:300], http_status=status if isinstance(status, int) else None)


def snapshot(db: Session) -> list[dict]:
    items = []
    for provider in PROVIDER_FIELDS:
        row = _row(db, provider)
        is_set = configured(provider)
        row.configured = is_set
        if not is_set:
            display = "not_configured"
        elif row.status == "rejected" or row.http_status in {401, 403}:
            display = "rejected"
        elif row.status == "error":
            display = "error"
        elif row.last_success_at:
            display = "ok"
        else:
            display = "not_configured" if not is_set else "unknown"
        items.append(
            {
                "provider": provider,
                "configured": is_set,
                "status": display,
                "detail": row.detail or "",
                "http_status": row.http_status,
                "last_success_at": iso(row.last_success_at),
                "last_error_at": iso(row.last_error_at),
                "last_checked_at": iso(row.last_checked_at),
            }
        )
    return items

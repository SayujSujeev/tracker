"""Authentication dependencies and audit records."""

from __future__ import annotations

import threading
import time

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey, AuditLog, User
from app.security import Principal, decode_token, hash_api_key
from app.timeutil import utcnow

bearer = HTTPBearer(auto_error=False)
_LOCK = threading.Lock()
_FAILURES: dict[str, list[float]] = {}

READ_ROLES = {"admin", "analyst", "viewer", "executive"}
OPERATORS = {"admin", "analyst"}
REPORT_ROLES = {"admin", "analyst", "executive"}
ADMINS = {"admin"}


def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return request.client.host if request.client else ""


def login_locked(email: str) -> bool:
    now = time.monotonic()
    with _LOCK:
        hits = [item for item in _FAILURES.get(email, []) if now - item < 900]
        _FAILURES[email] = hits
        return len(hits) >= 8


def login_failure(email: str) -> None:
    with _LOCK:
        _FAILURES.setdefault(email, []).append(time.monotonic())


def login_success(email: str) -> None:
    with _LOCK:
        _FAILURES.pop(email, None)


def audit(db: Session, principal: Principal, action: str, resource: str, detail: str = "", ip: str = "") -> None:
    db.add(AuditLog(actor=principal.email, action=action, resource=resource[:200], detail=detail[:2000], ip=ip[:64]))


def get_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> Principal:
    if credentials:
        try:
            payload = decode_token(credentials.credentials)
        except jwt.PyJWTError as exc:
            raise HTTPException(status_code=401, detail="Invalid session") from exc
        user = db.scalar(select(User).where(User.email == str(payload.get("sub", "")).lower(), User.is_active.is_(True)))
        if user is None or user.role != payload.get("role"):
            raise HTTPException(status_code=401, detail="Invalid session")
        return Principal(kind="user", email=user.email, role=user.role, label=user.email)
    raw = request.headers.get("x-api-key", "")
    if raw:
        record = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_api_key(raw), ApiKey.is_active.is_(True)))
        if record is None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        record.last_used_at = utcnow()
        return Principal(kind="api_key", email=record.name, role=record.role, label=record.prefix)
    raise HTTPException(status_code=401, detail="Authentication required")


def require(roles: set[str]):
    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return principal

    return dependency

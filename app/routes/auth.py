"""Users, sessions, and API keys."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey, User
from app.routes.deps import ADMINS, audit, client_ip, login_failure, login_locked, login_success, require
from app.security import Principal, create_access_token, generate_api_key, hash_api_key, hash_password, validate_password, verify_password
from app.timeutil import iso

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=200)


class UserIn(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    full_name: str = Field(default="", max_length=200)
    password: str = Field(min_length=12, max_length=200)
    role: str = Field(pattern="^(admin|analyst|viewer|executive)$")


class ApiKeyIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    role: str = Field(pattern="^(admin|analyst|viewer|executive)$")


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if login_locked(email):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    user = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
    if user is None or not verify_password(body.password, user.password_hash):
        login_failure(email)
        raise HTTPException(status_code=401, detail="Invalid email or password")
    login_success(email)
    token = create_access_token(user.email, user.role)
    audit(db, Principal("user", user.email, user.role, user.email), "login", "session", ip=client_ip(request))
    return {"access_token": token, "token_type": "bearer", "role": user.role, "email": user.email, "name": user.full_name}


@router.get("/me")
def me(principal: Principal = Depends(require({"admin", "analyst", "viewer", "executive"}))):
    return {"email": principal.email, "role": principal.role, "kind": principal.kind}


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    users = db.scalars(select(User).order_by(User.email)).all()
    return {
        "items": [
            {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role, "is_active": user.is_active, "created_at": iso(user.created_at)}
            for user in users
        ]
    }


@router.post("/users", status_code=201)
def create_user(body: UserIn, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(ADMINS))):
    email = body.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="User already exists")
    try:
        validate_password(body.password)
        password_hash = hash_password(body.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    user = User(email=email, full_name=body.full_name.strip(), password_hash=password_hash, role=body.role)
    db.add(user)
    audit(db, principal, "create_user", email, body.role, client_ip(request))
    db.flush()
    return {"id": user.id, "email": user.email, "role": user.role}


@router.post("/api-keys", status_code=201)
def create_key(body: ApiKeyIn, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(ADMINS))):
    raw = generate_api_key()
    record = ApiKey(name=body.name.strip(), prefix=raw[:12], key_hash=hash_api_key(raw), role=body.role)
    db.add(record)
    db.flush()
    audit(db, principal, "create_api_key", record.prefix, body.role, client_ip(request))
    return {"id": record.id, "prefix": record.prefix, "role": record.role, "api_key": raw}


@router.get("/api-keys")
def list_keys(db: Session = Depends(get_db), _: Principal = Depends(require(ADMINS))):
    rows = db.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return {
        "items": [
            {"id": row.id, "name": row.name, "prefix": row.prefix, "role": row.role, "is_active": row.is_active, "created_at": iso(row.created_at), "last_used_at": iso(row.last_used_at)}
            for row in rows
        ]
    }


@router.post("/api-keys/{key_id}/revoke")
def revoke_key(key_id: int, request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require(ADMINS))):
    record = db.get(ApiKey, key_id)
    if record is None:
        raise HTTPException(status_code=404, detail="API key not found")
    record.is_active = False
    audit(db, principal, "revoke_api_key", record.prefix, "", client_ip(request))
    return {"id": record.id, "is_active": False}

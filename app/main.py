"""FastAPI application for the Alshaya Threat Intelligence Platform."""

from __future__ import annotations

import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.bootstrap import bootstrap
from app.cache import cache
from app.config import settings
from app.database import init_db, session_scope
from app.errors import AppError
from app.logging_config import setup_logging
from app.routes import applications, auth, intel, ops

_HITS: dict[str, list[float]] = {}
_HIT_LOCK = threading.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    setup_logging()
    init_db()
    cache.clear_locks_for_role("api")
    with session_scope() as db:
        bootstrap(db)
    yield


def create_app() -> FastAPI:
    setup_logging()
    application = FastAPI(
        title="Alshaya Threat Intelligence Platform",
        version=__version__,
        summary="Defensive collection, brand protection, and indicator management for Alshaya Group.",
        description=(
            "Collects public reporting, tracks CVEs, scores brand risk, and exports review-before-enforcement "
            "indicator lists. Tor collection is off unless an administrator enables it. The platform does not "
            "access criminal marketplaces or store passwords."
        ),
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=[item.strip() for item in settings.cors_origins.split(",") if item.strip()],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )
    application.include_router(auth.router)
    application.include_router(intel.router)
    application.include_router(ops.router)
    application.include_router(applications.router)

    @application.middleware("http")
    async def protect(request: Request, call_next):
        if request.url.path != "/health":
            length = request.headers.get("content-length")
            if length and length.isdigit() and int(length) > 12_000_000:
                return JSONResponse(status_code=413, content={"detail": "Request body is too large"})
            ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            with _HIT_LOCK:
                hits = [item for item in _HITS.get(ip, []) if now - item < 60]
                if len(hits) >= 180:
                    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})
                hits.append(now)
                _HITS[ip] = hits
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @application.get("/health", tags=["operations"])
    def health():
        database = "ok"
        try:
            with session_scope() as db:
                db.connection()
        except Exception:
            database = "error"
        return {
            "status": "ok" if database == "ok" else "degraded",
            "version": __version__,
            "environment": settings.env,
            "database": database,
            "cache": cache.backend,
        }

    @application.get("/health/collection", tags=["operations"])
    def collection_health_probe():
        from app.ops_status import collection_freshness

        with session_scope() as db:
            body = collection_freshness(db)
        body["status"] = "stale" if body["stale"] else "ok"
        return body

    @application.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        return await http_exception_handler(request, exc)

    @application.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return await request_validation_exception_handler(request, exc)

    @application.exception_handler(AppError)
    async def app_error(_request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.message})

    @application.exception_handler(Exception)
    async def unhandled(_request: Request, exc: Exception):
        if isinstance(exc, (HTTPException, RequestValidationError, AppError)):
            raise exc
        import logging

        import uuid

        log_id = uuid.uuid4().hex[:12]
        logging.getLogger(__name__).exception("Unhandled error %s", log_id)
        return JSONResponse(status_code=500, content={"detail": f"Something went wrong. Reference {log_id}."})

    return application


app = create_app()

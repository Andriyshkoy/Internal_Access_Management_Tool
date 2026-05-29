from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.audit import (
    MAX_CORRELATION_ID_LENGTH,
    AuditRequestContext,
    reset_audit_auth_context,
    reset_audit_request_context,
    set_audit_auth_context,
    set_audit_request_context,
)
from app.config import get_settings
from app.db import SessionLocal, engine
from app.migrations import run_startup_migrations
from app.routers import (
    access_reviews,
    access_revocation_requests,
    audit,
    auth,
    dashboard,
    employees,
    lifecycle,
    manual_tasks,
    notifications,
    provisioning,
    requests,
    services,
    vault,
)
from app.seed import seed_database


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    if settings.auto_migrate:
        run_startup_migrations(engine, SessionLocal)
    if settings.seed_demo_data:
        with SessionLocal() as db:
            seed_database(db)
    yield


app = FastAPI(title="AccessHub API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def audit_context_middleware(request: Request, call_next):
    request_id = (request.headers.get("X-Request-ID") or uuid4().hex)[:MAX_CORRELATION_ID_LENGTH]
    correlation_id = (
        request.headers.get("X-Correlation-ID")
        or request_id
    )[:MAX_CORRELATION_ID_LENGTH]
    request_token = set_audit_request_context(
        AuditRequestContext(
            correlation_id=correlation_id,
            idempotency_key=request.headers.get("Idempotency-Key"),
            request_method=request.method,
            request_path=request.url.path,
            client_ip=request.client.host if request.client else None,
        )
    )
    auth_token = set_audit_auth_context(None)
    try:
        response = await call_next(request)
    finally:
        reset_audit_auth_context(auth_token)
        reset_audit_request_context(request_token)
    response.headers["X-Correlation-ID"] = correlation_id
    response.headers["X-Request-ID"] = request_id
    return response

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(employees.router)
app.include_router(services.router)
app.include_router(requests.router)
app.include_router(access_revocation_requests.router)
app.include_router(access_reviews.router)
app.include_router(provisioning.router)
app.include_router(lifecycle.router)
app.include_router(manual_tasks.router)
app.include_router(notifications.router)
app.include_router(vault.router)
app.include_router(audit.router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

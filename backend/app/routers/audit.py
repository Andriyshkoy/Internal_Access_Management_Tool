from __future__ import annotations

import csv
from datetime import datetime
from io import StringIO
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from sqlalchemy import Select, select
from sqlalchemy.orm import Session, joinedload

from app.audit import canonical_json, verify_audit_events
from app.db import get_db
from app.models import AuditEvent, Employee, UserRole, utcnow
from app.sanitization import sanitize_metadata
from app.schemas import AuditEventOut, AuditIntegrityOut
from app.security import require_roles

router = APIRouter(prefix="/audit-events", tags=["audit"])
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def audit_filters(
    *,
    actor_id: str | None,
    action: str | None,
    action_prefix: str | None,
    category: str | None,
    entity_type: str | None,
    entity_id: str | None,
    correlation_id: str | None,
    created_from: datetime | None,
    created_to: datetime | None,
) -> Select[tuple[AuditEvent]]:
    statement = select(AuditEvent).options(joinedload(AuditEvent.actor).joinedload(Employee.department))
    if actor_id:
        statement = statement.where(AuditEvent.actor_id == actor_id)
    if action:
        statement = statement.where(AuditEvent.action == action)
    if action_prefix:
        statement = statement.where(AuditEvent.action.like(f"{action_prefix}%"))
    if category:
        statement = statement.where(AuditEvent.category == category)
    if entity_type:
        statement = statement.where(AuditEvent.entity_type == entity_type)
    if entity_id:
        statement = statement.where(AuditEvent.entity_id == entity_id)
    if correlation_id:
        statement = statement.where(AuditEvent.correlation_id == correlation_id)
    if created_from:
        statement = statement.where(AuditEvent.created_at >= created_from)
    if created_to:
        statement = statement.where(AuditEvent.created_at <= created_to)
    return statement


def query_audit_events(
    db: Session,
    *,
    actor_id: str | None = None,
    action: str | None = None,
    action_prefix: str | None = None,
    category: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    correlation_id: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[AuditEvent]:
    statement = (
        audit_filters(
            actor_id=actor_id,
            action=action,
            action_prefix=action_prefix,
            category=category,
            entity_type=entity_type,
            entity_id=entity_id,
            correlation_id=correlation_id,
            created_from=created_from,
            created_to=created_to,
        )
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return list(db.execute(statement).unique().scalars())


@router.get("", response_model=list[AuditEventOut])
def list_audit_events(
    actor_id: str | None = None,
    action: str | None = None,
    action_prefix: str | None = None,
    category: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    correlation_id: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.AUDITOR)),
) -> list[dict[str, object]]:
    del current_user
    events = query_audit_events(
        db,
        actor_id=actor_id,
        action=action,
        action_prefix=action_prefix,
        category=category,
        entity_type=entity_type,
        entity_id=entity_id,
        correlation_id=correlation_id,
        created_from=created_from,
        created_to=created_to,
        limit=limit,
        offset=offset,
    )
    return [audit_response_row(event) for event in events]


@router.get("/export")
def export_audit_events(
    actor_id: str | None = None,
    action: str | None = None,
    action_prefix: str | None = None,
    category: str | None = None,
    entity_type: str | None = None,
    entity_id: str | None = None,
    correlation_id: str | None = None,
    created_from: datetime | None = None,
    created_to: datetime | None = None,
    format: Literal["csv", "json"] = "csv",
    limit: int = Query(1000, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.AUDITOR)),
):
    del current_user
    events = query_audit_events(
        db,
        actor_id=actor_id,
        action=action,
        action_prefix=action_prefix,
        category=category,
        entity_type=entity_type,
        entity_id=entity_id,
        correlation_id=correlation_id,
        created_from=created_from,
        created_to=created_to,
        limit=limit,
        offset=offset,
    )
    rows = [audit_export_row(event) for event in events]
    if format == "json":
        return JSONResponse(
            content=jsonable_encoder(rows),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=audit-events.json"},
        )
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=list(audit_csv_fields()))
    writer.writeheader()
    writer.writerows([audit_csv_row(row) for row in rows])
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=audit-events.csv"},
    )


def audit_csv_fields() -> tuple[str, ...]:
    return (
        "id",
        "created_at",
        "actor_id",
        "actor_email",
        "action",
        "category",
        "entity_type",
        "entity_id",
        "summary",
        "event_metadata",
        "actor_session_id",
        "actor_auth_method",
        "actor_provider_key",
        "actor_mfa_status",
        "correlation_id",
        "idempotency_key",
        "request_method",
        "request_path",
        "client_ip",
        "chain_index",
        "previous_hash",
        "event_hash",
        "hash_algorithm",
        "integrity_version",
    )


def audit_export_row(event: AuditEvent) -> dict[str, object]:
    return {
        "id": event.id,
        "created_at": event.created_at,
        "actor_id": event.actor_id,
        "actor_email": event.actor.email if event.actor else None,
        "action": event.action,
        "category": event.category,
        "entity_type": event.entity_type,
        "entity_id": event.entity_id,
        "summary": event.summary,
        "event_metadata": sanitize_metadata(event.event_metadata or {}),
        "actor_session_id": event.actor_session_id,
        "actor_auth_method": event.actor_auth_method,
        "actor_provider_key": event.actor_provider_key,
        "actor_mfa_status": event.actor_mfa_status,
        "correlation_id": event.correlation_id,
        "idempotency_key": event.idempotency_key,
        "request_method": event.request_method,
        "request_path": event.request_path,
        "client_ip": event.client_ip,
        "chain_index": event.chain_index,
        "previous_hash": event.previous_hash,
        "event_hash": event.event_hash,
        "hash_algorithm": event.hash_algorithm,
        "integrity_version": event.integrity_version,
    }


def audit_response_row(event: AuditEvent) -> dict[str, object]:
    row = audit_export_row(event)
    row["actor"] = event.actor
    return row


def audit_csv_row(row: dict[str, object]) -> dict[str, object]:
    csv_row = dict(row)
    csv_row["event_metadata"] = canonical_json(
        neutralize_csv_json_value(csv_row.get("event_metadata") or {})
    )
    return {
        field: neutralize_csv_cell(csv_row.get(field))
        for field in audit_csv_fields()
    }


def neutralize_csv_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: neutralize_csv_json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [neutralize_csv_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [neutralize_csv_json_value(item) for item in value]
    if isinstance(value, str):
        return neutralize_csv_cell(value)
    return value


def neutralize_csv_cell(value: object) -> str:
    if value is None:
        return ""
    cell = value if isinstance(value, str) else str(value)
    if cell.startswith(CSV_FORMULA_PREFIXES):
        return f"'{cell}"
    return cell


@router.get("/integrity", response_model=AuditIntegrityOut)
def verify_audit_integrity(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.AUDITOR)),
) -> AuditIntegrityOut:
    del current_user
    events = list(
        db.scalars(
            select(AuditEvent).order_by(AuditEvent.chain_index.asc(), AuditEvent.created_at.asc(), AuditEvent.id.asc())
        )
    )
    result = verify_audit_events(events)
    return AuditIntegrityOut(
        valid=result.valid,
        checked_events=result.checked_events,
        first_event_id=result.first_event_id,
        last_event_id=result.last_event_id,
        last_chain_index=result.last_chain_index,
        last_event_hash=result.last_event_hash,
        broken_event_id=result.broken_event_id,
        broken_chain_index=result.broken_chain_index,
        broken_reason=result.broken_reason,
        verified_at=utcnow(),
    )

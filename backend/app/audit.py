from __future__ import annotations

import hashlib
import json
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import AuditEvent, AuthSession, Employee, new_id, utcnow
from app.sanitization import sanitize_metadata

HASH_ALGORITHM = "sha256"
INTEGRITY_VERSION = 1
AUDIT_CHAIN_LOCK_KEY = 0xA0D17
MAX_AUDIT_CHAIN_RETRIES = 5
MAX_CORRELATION_ID_LENGTH = 120
MAX_IDEMPOTENCY_KEY_LENGTH = 240
MAX_REQUEST_METHOD_LENGTH = 12
MAX_REQUEST_PATH_LENGTH = 500
MAX_CLIENT_IP_LENGTH = 120


@dataclass(frozen=True)
class AuditRequestContext:
    correlation_id: str | None = None
    idempotency_key: str | None = None
    request_method: str | None = None
    request_path: str | None = None
    client_ip: str | None = None


@dataclass(frozen=True)
class AuditAuthContext:
    session_id: str | None = None
    auth_method: str | None = None
    provider_key: str | None = None
    mfa_status: str | None = None


@dataclass
class AuditIntegrityResult:
    valid: bool
    checked_events: int
    first_event_id: str | None
    last_event_id: str | None
    last_chain_index: int | None
    last_event_hash: str | None
    broken_event_id: str | None = None
    broken_chain_index: int | None = None
    broken_reason: str | None = None


_request_context: ContextVar[AuditRequestContext | None] = ContextVar(
    "audit_request_context",
    default=None,
)
_auth_context: ContextVar[AuditAuthContext | None] = ContextVar(
    "audit_auth_context",
    default=None,
)


def set_audit_request_context(context: AuditRequestContext) -> Token[AuditRequestContext | None]:
    return _request_context.set(normalize_audit_request_context(context))


def reset_audit_request_context(token: Token[AuditRequestContext | None]) -> None:
    _request_context.reset(token)


def set_audit_auth_context(auth_session: AuthSession | None) -> Token[AuditAuthContext | None]:
    context = audit_auth_context_from_session(auth_session)
    return _auth_context.set(context)


def audit_auth_context_from_session(auth_session: AuthSession | None) -> AuditAuthContext:
    if auth_session is None:
        return AuditAuthContext()
    return AuditAuthContext(
        session_id=auth_session.id,
        auth_method=auth_session.auth_method,
        provider_key=auth_session.provider_key,
        mfa_status=auth_session.mfa_status,
    )


def bind_audit_auth_context(db: Session, auth_session: AuthSession | None) -> None:
    context = audit_auth_context_from_session(auth_session)
    db.info["audit_auth_context"] = context
    _auth_context.set(context)


def reset_audit_auth_context(token: Token[AuditAuthContext | None]) -> None:
    _auth_context.reset(token)


def infer_audit_category(action: str, entity_type: str | None = None) -> str:
    prefix = action.split(".", 1)[0].strip().lower()
    category_by_prefix = {
        "access_expirations": "access_expiration",
        "access_grant": "access_grant",
        "access_request": "access_request",
        "access_revocation_request": "access_revocation_request",
        "access_review": "access_review",
        "auth": "authentication",
        "connector": "connector",
        "employee": "employee",
        "lifecycle": "lifecycle",
        "manual_task": "manual_task",
        "notification": "notification",
        "provisioning": "provisioning",
        "seed": "system",
        "vault": "vault",
    }
    if prefix in category_by_prefix:
        return category_by_prefix[prefix]
    if entity_type:
        return str(entity_type).strip().lower()[:80] or "general"
    return "general"


def audit(
    db: Session,
    actor: Employee | None,
    action: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    metadata: dict[str, Any] | None = None,
    *,
    category: str | None = None,
) -> AuditEvent:
    request_context = normalize_audit_request_context(_request_context.get() or AuditRequestContext())
    auth_context = _auth_context.get() or AuditAuthContext()
    session_auth_context = db.info.get("audit_auth_context")
    if not auth_context.session_id and isinstance(session_auth_context, AuditAuthContext):
        auth_context = session_auth_context

    last_conflict: IntegrityError | None = None
    for _ in range(MAX_AUDIT_CHAIN_RETRIES):
        try:
            previous_index, previous_hash = next_chain_position(db, lock=True)
            event = build_audit_event(
                actor,
                action,
                entity_type,
                entity_id,
                summary,
                metadata,
                category=category,
                request_context=request_context,
                auth_context=auth_context,
                previous_index=previous_index,
                previous_hash=previous_hash,
            )
            insert_audit_event(db, event)
            return event
        except IntegrityError as exc:
            if not is_audit_chain_index_conflict(exc):
                raise
            last_conflict = exc

    raise RuntimeError(
        "Failed to append audit event after repeated chain index conflicts."
    ) from last_conflict


def build_audit_event(
    actor: Employee | None,
    action: str,
    entity_type: str,
    entity_id: str,
    summary: str,
    metadata: dict[str, Any] | None,
    *,
    category: str | None,
    request_context: AuditRequestContext,
    auth_context: AuditAuthContext,
    previous_index: int,
    previous_hash: str | None,
) -> AuditEvent:
    event = AuditEvent(
        id=new_id(),
        actor_id=actor.id if actor else None,
        action=action,
        category=(category or infer_audit_category(action, entity_type))[:80],
        entity_type=entity_type,
        entity_id=entity_id,
        summary=summary,
        event_metadata=sanitize_metadata(metadata or {}),
        created_at=utcnow(),
        actor_session_id=auth_context.session_id,
        actor_auth_method=auth_context.auth_method,
        actor_provider_key=auth_context.provider_key,
        actor_mfa_status=auth_context.mfa_status,
        correlation_id=request_context.correlation_id,
        idempotency_key=request_context.idempotency_key,
        request_method=request_context.request_method,
        request_path=request_context.request_path,
        client_ip=request_context.client_ip,
        chain_index=previous_index + 1,
        previous_hash=previous_hash,
        hash_algorithm=HASH_ALGORITHM,
        integrity_version=INTEGRITY_VERSION,
    )
    event.event_hash = compute_audit_event_hash(event)
    return event


def insert_audit_event(db: Session, event: AuditEvent) -> None:
    connection = db.connection()
    savepoint = connection.begin_nested()
    try:
        connection.execute(AuditEvent.__table__.insert().values(audit_event_insert_values(event)))
        savepoint.commit()
    except Exception:
        savepoint.rollback()
        raise


def audit_event_insert_values(event: AuditEvent) -> dict[str, Any]:
    return {
        column.name: getattr(event, column.name)
        for column in AuditEvent.__table__.columns
    }


def next_chain_position(db: Session, *, lock: bool = False) -> tuple[int, str | None]:
    if lock:
        lock_audit_chain(db)
    with db.no_autoflush:
        last_event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.chain_index.is_not(None))
            .order_by(AuditEvent.chain_index.desc(), AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(1)
        )
    if last_event is None or last_event.chain_index is None:
        return 0, None
    return int(last_event.chain_index), last_event.event_hash


def lock_audit_chain(db: Session) -> None:
    bind = db.get_bind()
    if bind.dialect.name != "postgresql":
        return
    db.execute(text("SELECT pg_advisory_xact_lock(:lock_key)"), {"lock_key": AUDIT_CHAIN_LOCK_KEY})


def is_audit_chain_index_conflict(exc: IntegrityError) -> bool:
    message = f"{exc} {getattr(exc, 'orig', '')}".lower()
    return (
        "uq_audit_events_chain_index" in message
        or "audit_events.chain_index" in message
        or ("audit_events" in message and "chain_index" in message and "unique" in message)
    )


def normalize_audit_request_context(context: AuditRequestContext) -> AuditRequestContext:
    return AuditRequestContext(
        correlation_id=bounded_text(context.correlation_id, MAX_CORRELATION_ID_LENGTH),
        idempotency_key=bounded_text(context.idempotency_key, MAX_IDEMPOTENCY_KEY_LENGTH),
        request_method=bounded_text(context.request_method, MAX_REQUEST_METHOD_LENGTH),
        request_path=bounded_text(context.request_path, MAX_REQUEST_PATH_LENGTH),
        client_ip=bounded_text(context.client_ip, MAX_CLIENT_IP_LENGTH),
    )


def bounded_text(value: str | None, max_length: int) -> str | None:
    if value is None:
        return None
    normalized = str(value)
    if not normalized:
        return None
    return normalized[:max_length]


def canonical_json(value: Any) -> str:
    return json.dumps(
        canonicalize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def canonicalize(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): canonicalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [canonicalize(item) for item in value]
    if isinstance(value, tuple):
        return [canonicalize(item) for item in value]
    if isinstance(value, datetime):
        normalized = value
        if normalized.tzinfo is None or normalized.utcoffset() is None:
            normalized = normalized.replace(tzinfo=timezone.utc)
        return normalized.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return value


def audit_hash_payload(event: AuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "actor_id": event.actor_id,
        "action": event.action,
        "category": event.category,
        "entity_type": event.entity_type,
        "entity_id": event.entity_id,
        "summary": event.summary,
        "event_metadata": event.event_metadata or {},
        "created_at": event.created_at,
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
        "hash_algorithm": event.hash_algorithm,
        "integrity_version": event.integrity_version,
    }


def compute_audit_event_hash(event: AuditEvent) -> str:
    payload = canonical_json(audit_hash_payload(event))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_audit_events(events: list[AuditEvent]) -> AuditIntegrityResult:
    first_event_id = events[0].id if events else None
    previous_hash: str | None = None
    previous_index = 0
    last_event_id: str | None = None
    last_chain_index: int | None = None
    last_event_hash: str | None = None

    for checked, event in enumerate(events, start=1):
        last_event_id = event.id
        last_chain_index = event.chain_index
        last_event_hash = event.event_hash
        if event.chain_index != previous_index + 1:
            return AuditIntegrityResult(
                valid=False,
                checked_events=checked,
                first_event_id=first_event_id,
                last_event_id=last_event_id,
                last_chain_index=last_chain_index,
                last_event_hash=last_event_hash,
                broken_event_id=event.id,
                broken_chain_index=event.chain_index,
                broken_reason="chain_index_gap",
            )
        if event.previous_hash != previous_hash:
            return AuditIntegrityResult(
                valid=False,
                checked_events=checked,
                first_event_id=first_event_id,
                last_event_id=last_event_id,
                last_chain_index=last_chain_index,
                last_event_hash=last_event_hash,
                broken_event_id=event.id,
                broken_chain_index=event.chain_index,
                broken_reason="previous_hash_mismatch",
            )
        if event.hash_algorithm != HASH_ALGORITHM or event.integrity_version != INTEGRITY_VERSION:
            return AuditIntegrityResult(
                valid=False,
                checked_events=checked,
                first_event_id=first_event_id,
                last_event_id=last_event_id,
                last_chain_index=last_chain_index,
                last_event_hash=last_event_hash,
                broken_event_id=event.id,
                broken_chain_index=event.chain_index,
                broken_reason="unsupported_hash_metadata",
            )
        recomputed_hash = compute_audit_event_hash(event)
        if event.event_hash != recomputed_hash:
            return AuditIntegrityResult(
                valid=False,
                checked_events=checked,
                first_event_id=first_event_id,
                last_event_id=last_event_id,
                last_chain_index=last_chain_index,
                last_event_hash=last_event_hash,
                broken_event_id=event.id,
                broken_chain_index=event.chain_index,
                broken_reason="event_hash_mismatch",
            )
        previous_hash = event.event_hash
        previous_index = event.chain_index

    return AuditIntegrityResult(
        valid=True,
        checked_events=len(events),
        first_event_id=first_event_id,
        last_event_id=last_event_id,
        last_chain_index=last_chain_index,
        last_event_hash=last_event_hash,
    )

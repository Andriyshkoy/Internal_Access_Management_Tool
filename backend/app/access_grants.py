from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.audit import audit
from app.models import (
    AccessGrant,
    AccessRequest,
    Employee,
    GrantStatus,
    SecretAccessGrant,
    SecretRecord,
    Service,
    UserRole,
)
from app.notifications import publish_access_grant_revoked

OUTSTANDING_GRANT_STATUSES = (
    GrantStatus.ACTIVE.value,
    GrantStatus.PENDING_REVOCATION.value,
)
GRANT_FULL_INVENTORY_ROLES = {
    UserRole.SECURITY_ADMIN.value,
    UserRole.AUDITOR.value,
    UserRole.HR.value,
}


@dataclass
class RevokeAccessGrantResult:
    grant: AccessGrant
    removed_secret_grants: int


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def scope_access_grants(statement, user: Employee):
    if user.role in GRANT_FULL_INVENTORY_ROLES:
        return statement
    owned_service_grant = AccessGrant.service.has(Service.owner_id == user.id)
    if user.role == UserRole.MANAGER.value:
        return statement.where(
            or_(
                AccessGrant.employee_id == user.id,
                AccessGrant.employee.has(Employee.manager_id == user.id),
                owned_service_grant,
            )
        )
    return statement.where(or_(AccessGrant.employee_id == user.id, owned_service_grant))


def ensure_future_expiry(expires_at: datetime | None) -> datetime | None:
    normalized = as_utc(expires_at)
    if normalized is not None and normalized <= utc_now():
        raise HTTPException(
            status_code=422,
            detail="expires_at must be in the future",
        )
    return normalized


def request_is_expired(access_request: AccessRequest, now: datetime | None = None) -> bool:
    expires_at = as_utc(access_request.expires_at)
    if expires_at is None:
        return False
    return expires_at <= (now or utc_now())


def ensure_request_not_expired(access_request: AccessRequest) -> None:
    if request_is_expired(access_request):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Access request has expired",
        )


def remove_vault_access_if_no_outstanding_grant(
    db: Session,
    grant: AccessGrant,
    actor: Employee,
) -> int:
    other_outstanding_grant = db.scalar(
        select(AccessGrant)
        .where(
            AccessGrant.id != grant.id,
            AccessGrant.employee_id == grant.employee_id,
            AccessGrant.service_id == grant.service_id,
            AccessGrant.status.in_(OUTSTANDING_GRANT_STATUSES),
        )
        .order_by(AccessGrant.granted_at.desc(), AccessGrant.id.desc())
        .limit(1)
    )
    if other_outstanding_grant is not None:
        linked_secret_grants = list(
            db.scalars(
                select(SecretAccessGrant)
                .join(SecretAccessGrant.secret)
                .where(
                    SecretAccessGrant.employee_id == grant.employee_id,
                    SecretAccessGrant.access_grant_id == grant.id,
                    SecretRecord.service_id == grant.service_id,
                )
            )
        )
        for secret_grant in linked_secret_grants:
            secret_grant.access_grant_id = other_outstanding_grant.id
            secret_grant.expires_at = other_outstanding_grant.expires_at
        return 0

    secret_grants = list(
        db.scalars(
            select(SecretAccessGrant)
            .join(SecretAccessGrant.secret)
            .where(
                SecretAccessGrant.employee_id == grant.employee_id,
                SecretRecord.service_id == grant.service_id,
            )
            .options(joinedload(SecretAccessGrant.secret))
        )
    )
    for secret_grant in secret_grants:
        audit(
            db,
            actor,
            "vault.secret_access_revoked",
            "secret",
            secret_grant.secret_id,
            f"Revoked vault access for {grant.employee.email}",
            {"grant_id": grant.id, "service_id": grant.service_id, "access_grant_id": grant.id},
        )
        db.delete(secret_grant)
    return len(secret_grants)


def revoke_access_grant(
    db: Session,
    grant: AccessGrant,
    actor: Employee,
    reason: str,
    *,
    notify: bool = True,
    revocation_request: Any | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> RevokeAccessGrantResult:
    if grant.status not in OUTSTANDING_GRANT_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Access grant is not active or pending revocation",
        )

    now = utc_now()
    previous_status = grant.status
    grant.status = GrantStatus.REVOKED.value
    grant.revoked_at = now
    grant.revoked_by_id = actor.id
    grant.revocation_reason = reason

    removed_secret_grants = remove_vault_access_if_no_outstanding_grant(db, grant, actor)
    metadata = {
        "previous_status": previous_status,
        "service_id": grant.service_id,
        "access_level_id": grant.access_level_id,
        "request_id": grant.request_id,
        "removed_secret_grants": removed_secret_grants,
    }
    if revocation_request is not None:
        metadata.update(
            {
                "revocation_request_id": revocation_request.id,
                "reason_code": revocation_request.reason_code,
                "source": revocation_request.source,
                "suppress_target_notification": revocation_request.suppress_target_notification,
                "self_action": actor.id == grant.employee_id,
            }
        )
    if extra_metadata:
        metadata.update(extra_metadata)

    audit(
        db,
        actor,
        "access_grant.revoked",
        "access_grant",
        grant.id,
        f"Revoked {grant.service.name} access for {grant.employee.email}",
        metadata,
    )
    if notify:
        publish_access_grant_revoked(
            db,
            grant,
            actor,
            previous_status,
            removed_secret_grants,
            metadata=metadata,
            suppress_target_notification=bool(
                revocation_request is not None
                and revocation_request.suppress_target_notification
            ),
        )
    return RevokeAccessGrantResult(grant=grant, removed_secret_grants=removed_secret_grants)

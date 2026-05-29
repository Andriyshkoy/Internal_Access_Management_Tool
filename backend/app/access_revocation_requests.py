from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.access_grants import OUTSTANDING_GRANT_STATUSES, revoke_access_grant
from app.audit import audit
from app.manual_tasks import (
    ACTIONABLE_TASK_STATUSES,
    create_revoke_task_for_grant,
    sanitize_manual_text,
)
from app.models import (
    AccessGrant,
    AccessRevocationReasonCode,
    AccessRevocationRequest,
    AccessRevocationRequestStatus,
    AccessRevocationSource,
    Employee,
    GrantStatus,
    ManualTask,
    ManualTaskPriority,
    ManualTaskStatus,
    ManualTaskType,
    ProvisioningType,
    Service,
    UserRole,
    new_id,
)
from app.notifications import (
    publish_access_revocation_request_approval_required,
    publish_access_revocation_request_approved,
    publish_access_revocation_request_canceled,
    publish_access_revocation_request_completed,
    publish_access_revocation_request_created,
    publish_access_revocation_request_failed,
    publish_access_revocation_request_pending_action,
    publish_access_revocation_request_rejected,
)
from app.policies import ensure_write_actor

OPEN_REQUEST_STATUSES = {
    AccessRevocationRequestStatus.PENDING_APPROVAL.value,
    AccessRevocationRequestStatus.PENDING_ACTION.value,
}
API_EXECUTION_PROVISIONING_TYPES = {
    ProvisioningType.API_MOCK.value,
    ProvisioningType.VAULT.value,
}
FULL_REVOCATION_VISIBILITY_ROLES = {
    UserRole.SECURITY_ADMIN.value,
    UserRole.AUDITOR.value,
    UserRole.HR.value,
}


@dataclass(frozen=True)
class DashboardRevocationRequestCounts:
    open_revocation_requests: int
    revocation_requests_pending_approval: int
    revocation_requests_pending_action: int


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def request_options():
    return (
        joinedload(AccessRevocationRequest.access_grant)
        .joinedload(AccessGrant.employee)
        .joinedload(Employee.department),
        joinedload(AccessRevocationRequest.access_grant)
        .joinedload(AccessGrant.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(AccessRevocationRequest.access_grant).joinedload(AccessGrant.access_level),
        joinedload(AccessRevocationRequest.access_grant)
        .joinedload(AccessGrant.revoked_by)
        .joinedload(Employee.department),
        joinedload(AccessRevocationRequest.employee).joinedload(Employee.department),
        joinedload(AccessRevocationRequest.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(AccessRevocationRequest.service).joinedload(Service.access_levels),
        joinedload(AccessRevocationRequest.access_level),
        joinedload(AccessRevocationRequest.requester).joinedload(Employee.department),
        joinedload(AccessRevocationRequest.approved_by).joinedload(Employee.department),
        joinedload(AccessRevocationRequest.rejected_by).joinedload(Employee.department),
        joinedload(AccessRevocationRequest.canceled_by).joinedload(Employee.department),
        joinedload(AccessRevocationRequest.completed_by).joinedload(Employee.department),
    )


def scope_revocation_requests(statement, user: Employee):
    if user.role in FULL_REVOCATION_VISIBILITY_ROLES:
        return statement
    own_request = or_(
        AccessRevocationRequest.employee_id == user.id,
        AccessRevocationRequest.requester_id == user.id,
    )
    owned_service = AccessRevocationRequest.service.has(Service.owner_id == user.id)
    if user.role == UserRole.MANAGER.value:
        return statement.where(
            or_(
                own_request,
                AccessRevocationRequest.employee.has(Employee.manager_id == user.id),
                owned_service,
            )
        )
    return statement.where(or_(own_request, owned_service))


def get_request_or_404(
    db: Session,
    request_id: str,
    user: Employee,
) -> AccessRevocationRequest:
    request = db.scalar(
        scope_revocation_requests(select(AccessRevocationRequest), user)
        .where(AccessRevocationRequest.id == request_id)
        .options(*request_options())
        .execution_options(populate_existing=True)
    )
    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Access revocation request not found",
        )
    return request


def open_request_for_grant(
    db: Session,
    grant_id: str,
) -> AccessRevocationRequest | None:
    return db.scalar(
        select(AccessRevocationRequest)
        .where(
            AccessRevocationRequest.access_grant_id == grant_id,
            AccessRevocationRequest.status.in_(OPEN_REQUEST_STATUSES),
        )
        .options(*request_options())
        .order_by(AccessRevocationRequest.created_at.desc(), AccessRevocationRequest.id.desc())
        .limit(1)
    )


def open_revocation_request_integrity_error(exc: IntegrityError) -> bool:
    message = str(exc.orig).lower()
    return (
        "uq_access_revocation_requests_open_grant" in message
        or (
            "access_revocation_requests" in message
            and "access_grant_id" in message
        )
    )


def add_open_request_or_reload(
    db: Session,
    request: AccessRevocationRequest,
) -> tuple[AccessRevocationRequest, bool]:
    try:
        with db.begin_nested():
            db.add(request)
            db.flush()
    except IntegrityError as exc:
        if not open_revocation_request_integrity_error(exc):
            raise
        existing = open_request_for_grant(db, request.access_grant_id)
        if existing is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Open revocation request already exists",
            ) from exc
        return existing, False
    return request, True


def grant_snapshot(grant: AccessGrant) -> dict[str, Any]:
    return {
        "grant_id": grant.id,
        "grant_status": grant.status,
        "reason": grant.reason,
        "granted_at": grant.granted_at.isoformat() if grant.granted_at else None,
        "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
        "employee": {
            "id": grant.employee_id,
            "full_name": grant.employee.full_name,
            "email": grant.employee.email,
            "department": grant.employee.department.name if grant.employee.department else None,
            "manager_id": grant.employee.manager_id,
        },
        "service": {
            "id": grant.service_id,
            "name": grant.service.name,
            "criticality": grant.service.criticality,
            "owner_id": grant.service.owner_id,
            "provisioning_type": grant.service.provisioning_type,
        },
        "access_level": {
            "id": grant.access_level_id,
            "name": grant.access_level.name,
            "risk_score": grant.access_level.risk_score,
        },
    }


def policy_snapshot(grant: AccessGrant, actor: Employee | None, *, emergency: bool = False) -> dict[str, Any]:
    return {
        "workflow": "access_revocation_request",
        "emergency": emergency,
        "actor_role": actor.role if actor else None,
        "service": {
            "id": grant.service_id,
            "name": grant.service.name,
            "criticality": grant.service.criticality,
            "provisioning_type": grant.service.provisioning_type,
            "owner_id": grant.service.owner_id,
        },
        "access_level": {
            "id": grant.access_level_id,
            "name": grant.access_level.name,
            "risk_score": grant.access_level.risk_score,
        },
    }


def priority_for(grant: AccessGrant, reason_code: str, *, emergency: bool = False) -> str:
    if emergency or reason_code == AccessRevocationReasonCode.SECURITY_RISK.value:
        return ManualTaskPriority.CRITICAL.value
    try:
        service_priority = ManualTaskPriority(grant.service.criticality).value
    except ValueError:
        service_priority = ManualTaskPriority.MEDIUM.value
    if service_priority in {ManualTaskPriority.HIGH.value, ManualTaskPriority.CRITICAL.value}:
        return service_priority
    return ManualTaskPriority.MEDIUM.value


def source_for_actor(actor: Employee, grant: AccessGrant) -> str:
    if actor.id == grant.employee_id:
        return AccessRevocationSource.USER_REQUEST.value
    if actor.role == UserRole.SECURITY_ADMIN.value:
        return AccessRevocationSource.SECURITY_REQUEST.value
    return AccessRevocationSource.MANAGER_REQUEST.value


def revocation_reason(request: AccessRevocationRequest, note: str | None = None) -> str:
    parts = []
    seen = set()
    for value in (request.reason_code, request.reason_note, note):
        part = (value or "").strip()
        if part and part not in seen:
            parts.append(part)
            seen.add(part)
    return " | ".join(parts)


def request_audit_metadata(
    request: AccessRevocationRequest,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metadata = {
        "revocation_request_id": request.id,
        "grant_id": request.access_grant_id,
        "requester_id": request.requester_id,
        "target_employee_id": request.employee_id,
        "service_id": request.service_id,
        "access_level_id": request.access_level_id,
        "status": request.status,
        "source": request.source,
        "reason_code": request.reason_code,
        "priority": request.priority,
        "suppress_target_notification": request.suppress_target_notification,
        "access_review_item_id": request.access_review_item_id,
        "self_action": False,
    }
    if extra:
        metadata.update(extra)
    return metadata


def ensure_grant_can_be_requested(grant: AccessGrant) -> None:
    if grant.status not in OUTSTANDING_GRANT_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Access grant is not active or pending revocation",
        )


def ensure_can_create(
    actor: Employee,
    grant: AccessGrant,
    reason_code: str,
    *,
    suppress_target_notification: bool,
    emergency: bool,
) -> None:
    ensure_write_actor(actor)
    ensure_grant_can_be_requested(grant)
    if suppress_target_notification and actor.role != UserRole.SECURITY_ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only security admins can suppress target notification",
        )
    if emergency and actor.role != UserRole.SECURITY_ADMIN.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only security admins can use emergency revocation",
        )
    if actor.role == UserRole.HR.value:
        if reason_code != AccessRevocationReasonCode.ROLE_CHANGE.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="HR can only request role_change revocations",
            )
        return
    if actor.role == UserRole.SECURITY_ADMIN.value:
        return
    if actor.id == grant.employee_id:
        return
    if actor.role == UserRole.MANAGER.value and grant.employee.manager_id == actor.id:
        return
    if grant.service.owner_id == actor.id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Cannot request revocation for this access grant",
    )


def ensure_can_approve(actor: Employee, request: AccessRevocationRequest) -> None:
    ensure_write_actor(actor)
    if actor.id in {request.requester_id, request.employee_id}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requester or target cannot approve this revocation request",
        )
    if actor.role == UserRole.SECURITY_ADMIN.value:
        return
    if request.service.owner_id == actor.id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Cannot decide this revocation request",
    )


def ensure_can_execute(actor: Employee, request: AccessRevocationRequest) -> None:
    ensure_write_actor(actor)
    if actor.id == request.employee_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target cannot execute own revocation request",
        )
    if actor.role == UserRole.SECURITY_ADMIN.value:
        return
    if request.service.owner_id == actor.id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Cannot execute this revocation request",
    )


def ensure_pending_approval(request: AccessRevocationRequest) -> None:
    if request.status != AccessRevocationRequestStatus.PENDING_APPROVAL.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revocation request is not pending approval",
        )


def ensure_pending_action(request: AccessRevocationRequest) -> None:
    if request.status != AccessRevocationRequestStatus.PENDING_ACTION.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revocation request is not pending action",
        )


def mark_pending_action(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
    *,
    note: str = "",
    notify: bool = True,
    create_task: bool = True,
) -> ManualTask | None:
    now = utc_now()
    request.status = AccessRevocationRequestStatus.PENDING_ACTION.value
    request.updated_at = now
    if note:
        request.decision_note = sanitize_manual_text(note)
    grant = request.access_grant
    if grant.status == GrantStatus.ACTIVE.value:
        grant.status = GrantStatus.PENDING_REVOCATION.value
    grant.revocation_reason = revocation_reason(request, request.decision_note)
    if request.source == AccessRevocationSource.EXPIRATION.value and grant.expiration_processed_at is None:
        grant.expiration_processed_at = now

    task = None
    if create_task:
        task = create_revoke_task_for_grant(
            db,
            grant,
            actor,
            source=request.source,
            access_review_item_id=request.access_review_item_id,
            access_revocation_request_id=request.id,
            notify=notify,
        )
    audit(
        db,
        actor,
        "access_revocation_request.pending_action",
        "access_revocation_request",
        request.id,
        f"Marked revocation request pending action for {request.employee.email}",
        request_audit_metadata(
            request,
            {
                "manual_task_id": task.id if task else None,
                "provisioning_type": request.service.provisioning_type,
            },
        ),
    )
    if notify:
        publish_access_revocation_request_pending_action(db, request, actor)
    return task


def ensure_pending_action_revoke_task(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
    *,
    notify: bool = True,
    create_task: bool = True,
) -> ManualTask | None:
    if not create_task:
        return None
    return create_revoke_task_for_grant(
        db,
        request.access_grant,
        actor,
        source=request.source,
        access_review_item_id=request.access_review_item_id,
        access_revocation_request_id=request.id,
        notify=notify,
    )


def create_revocation_request(
    db: Session,
    *,
    grant: AccessGrant,
    actor: Employee,
    reason_code: str,
    reason_note: str = "",
    suppress_target_notification: bool = False,
    emergency: bool = False,
    source: str | None = None,
) -> AccessRevocationRequest:
    normalized_reason = AccessRevocationReasonCode(reason_code).value
    ensure_can_create(
        actor,
        grant,
        normalized_reason,
        suppress_target_notification=suppress_target_notification,
        emergency=emergency,
    )
    normalized_source = source or source_for_actor(actor, grant)
    existing = open_request_for_grant(db, grant.id)
    if grant.status == GrantStatus.PENDING_REVOCATION.value:
        request = create_or_reuse_pending_action_request(
            db,
            grant=grant,
            actor=actor,
            source=normalized_source,
            reason_code=normalized_reason,
            reason_note=reason_note,
            suppress_target_notification=suppress_target_notification,
            emergency=emergency,
            create_task=not emergency,
        )
        if emergency:
            apply_emergency_revocation_request(
                db,
                request,
                grant,
                actor,
            )
        return request
    if existing is not None:
        if emergency:
            apply_emergency_revocation_request(
                db,
                existing,
                grant,
                actor,
            )
        return existing

    request = AccessRevocationRequest(
        id=new_id(),
        access_grant_id=grant.id,
        employee_id=grant.employee_id,
        service_id=grant.service_id,
        access_level_id=grant.access_level_id,
        requester_id=actor.id,
        status=AccessRevocationRequestStatus.PENDING_APPROVAL.value,
        source=normalized_source,
        reason_code=normalized_reason,
        reason_note=sanitize_manual_text(reason_note),
        priority=priority_for(grant, normalized_reason, emergency=emergency),
        suppress_target_notification=suppress_target_notification,
        policy_snapshot=policy_snapshot(grant, actor, emergency=emergency),
        grant_snapshot=grant_snapshot(grant),
    )
    request, inserted = add_open_request_or_reload(db, request)
    if not inserted:
        if emergency:
            apply_emergency_revocation_request(
                db,
                request,
                grant,
                actor,
            )
        return request

    audit(
        db,
        actor,
        "access_revocation_request.created",
        "access_revocation_request",
        request.id,
        f"Created revocation request for {grant.service.name} access to {grant.employee.email}",
        request_audit_metadata(request, {"emergency": emergency, "self_action": actor.id == grant.employee_id}),
    )
    publish_access_revocation_request_created(db, request, actor)

    if emergency:
        now = utc_now()
        request.approved_at = now
        request.approved_by_id = actor.id
        mark_pending_action(
            db,
            request,
            actor,
            note="Emergency security revocation",
            create_task=False,
        )
        finalize_request(
            db,
            request,
            actor,
            evidence_note=reason_note or "Emergency security revocation",
            external_reference="",
        )
        cancel_open_revoke_tasks_for_grant(
            db,
            grant.id,
            actor,
            "Completed by emergency security revocation",
        )
    else:
        publish_access_revocation_request_approval_required(db, request, actor)
    return request


def apply_emergency_revocation_request(
    db: Session,
    request: AccessRevocationRequest,
    grant: AccessGrant,
    actor: Employee,
) -> None:
    if request.status == AccessRevocationRequestStatus.PENDING_APPROVAL.value:
        now = utc_now()
        request.approved_at = now
        request.approved_by_id = actor.id
        mark_pending_action(
            db,
            request,
            actor,
            note="Emergency security revocation",
            create_task=False,
        )
    finalize_request(
        db,
        request,
        actor,
        evidence_note=revocation_reason(request),
        external_reference="",
    )
    cancel_open_revoke_tasks_for_grant(
        db,
        grant.id,
        actor,
        "Completed by emergency security revocation",
    )


def create_or_reuse_pending_action_request(
    db: Session,
    *,
    grant: AccessGrant,
    actor: Employee,
    source: str,
    reason_code: str,
    reason_note: str = "",
    suppress_target_notification: bool = False,
    emergency: bool = False,
    access_review_item_id: str | None = None,
    notify: bool = True,
    create_task: bool = True,
) -> AccessRevocationRequest:
    ensure_write_actor(actor)
    ensure_grant_can_be_requested(grant)
    normalized_source = AccessRevocationSource(source).value
    normalized_reason = AccessRevocationReasonCode(reason_code).value
    request = open_request_for_grant(db, grant.id)
    inserted = False
    if request is None:
        now = utc_now()
        request = AccessRevocationRequest(
            id=new_id(),
            access_grant_id=grant.id,
            employee_id=grant.employee_id,
            service_id=grant.service_id,
            access_level_id=grant.access_level_id,
            requester_id=actor.id,
            status=AccessRevocationRequestStatus.PENDING_ACTION.value,
            source=normalized_source,
            reason_code=normalized_reason,
            reason_note=sanitize_manual_text(reason_note),
            priority=priority_for(grant, normalized_reason, emergency=emergency),
            suppress_target_notification=suppress_target_notification,
            policy_snapshot=policy_snapshot(grant, actor, emergency=emergency),
            decision_note=sanitize_manual_text(reason_note),
            access_review_item_id=access_review_item_id,
            requested_at=now,
            approved_at=now,
            approved_by_id=actor.id,
            grant_snapshot=grant_snapshot(grant),
        )
        request, inserted = add_open_request_or_reload(db, request)
        if inserted:
            audit(
                db,
                actor,
                "access_revocation_request.created",
                "access_revocation_request",
                request.id,
                f"Created system revocation request for {grant.service.name} access to {grant.employee.email}",
                request_audit_metadata(request),
            )
            publish_access_revocation_request_created(db, request, actor)
    if not inserted:
        if request.status == AccessRevocationRequestStatus.PENDING_ACTION.value:
            ensure_pending_action_revoke_task(
                db,
                request,
                actor,
                notify=notify,
                create_task=create_task,
            )
            return request
        if request.status == AccessRevocationRequestStatus.PENDING_APPROVAL.value:
            request.approved_at = request.approved_at or utc_now()
            request.approved_by_id = request.approved_by_id or actor.id
    mark_pending_action(db, request, actor, notify=notify, create_task=create_task)
    return request


def backfill_reason_for_pending_revocation(grant: AccessGrant) -> tuple[str, str]:
    reason_text = f"{grant.revocation_reason or ''} {grant.reason or ''}".lower()
    expires_at = normalize_utc(grant.expires_at)
    expired = expires_at is not None and expires_at <= utc_now()
    if "expir" in reason_text or grant.expiration_processed_at is not None or expired:
        return AccessRevocationSource.EXPIRATION.value, AccessRevocationReasonCode.EXPIRED.value
    return AccessRevocationSource.SECURITY_REQUEST.value, AccessRevocationReasonCode.SECURITY_RISK.value


def ensure_request_backfill_defaults(
    request: AccessRevocationRequest,
    grant: AccessGrant,
    source: str,
    reason_code: str,
) -> None:
    request.source = request.source or source
    request.reason_code = request.reason_code or reason_code
    request.priority = request.priority or priority_for(grant, request.reason_code)
    if request.reason_note is None:
        request.reason_note = ""
    if request.decision_note is None:
        request.decision_note = ""
    if request.evidence_note is None:
        request.evidence_note = ""
    if request.external_reference is None:
        request.external_reference = ""
    if not request.policy_snapshot:
        request.policy_snapshot = policy_snapshot(grant, None)
    if not request.grant_snapshot:
        request.grant_snapshot = grant_snapshot(grant)


def backfill_pending_revocation_requests(db: Session) -> int:
    pending_count = db.scalar(
        select(func.count())
        .select_from(AccessGrant)
        .where(AccessGrant.status == GrantStatus.PENDING_REVOCATION.value)
    )
    if not pending_count:
        return 0

    grants = list(
        db.scalars(
            select(AccessGrant)
            .where(AccessGrant.status == GrantStatus.PENDING_REVOCATION.value)
            .options(
                joinedload(AccessGrant.employee).joinedload(Employee.department),
                joinedload(AccessGrant.service).joinedload(Service.owner).joinedload(Employee.department),
                joinedload(AccessGrant.access_level),
                joinedload(AccessGrant.revoked_by).joinedload(Employee.department),
            )
        )
    )
    repaired = 0
    for grant in grants:
        source, reason_code = backfill_reason_for_pending_revocation(grant)
        request = open_request_for_grant(db, grant.id)
        inserted = False
        if request is None:
            now = utc_now()
            reason_note = sanitize_manual_text(
                grant.revocation_reason or grant.reason or "Backfilled pending revocation workflow"
            )
            request = AccessRevocationRequest(
                id=new_id(),
                access_grant_id=grant.id,
                employee_id=grant.employee_id,
                service_id=grant.service_id,
                access_level_id=grant.access_level_id,
                requester_id=None,
                status=AccessRevocationRequestStatus.PENDING_ACTION.value,
                source=source,
                reason_code=reason_code,
                reason_note=reason_note,
                priority=priority_for(grant, reason_code),
                suppress_target_notification=False,
                policy_snapshot=policy_snapshot(grant, None),
                decision_note="",
                requested_at=now,
                approved_at=now,
                grant_snapshot=grant_snapshot(grant),
            )
            request, inserted = add_open_request_or_reload(db, request)
            if inserted:
                audit(
                    db,
                    None,
                    "access_revocation_request.backfilled",
                    "access_revocation_request",
                    request.id,
                    f"Backfilled revocation request for pending revocation grant {grant.id}",
                    request_audit_metadata(request, {"backfill": True}),
                )

        ensure_request_backfill_defaults(request, grant, source, reason_code)
        was_pending_action = request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
        if not was_pending_action:
            request.approved_at = request.approved_at or utc_now()
        mark_pending_action(db, request, None, notify=False)
        if inserted or not was_pending_action:
            repaired += 1
    return repaired


def approve_request(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
    *,
    note: str = "",
) -> AccessRevocationRequest:
    ensure_pending_approval(request)
    ensure_can_approve(actor, request)
    now = utc_now()
    request.approved_at = now
    request.approved_by_id = actor.id
    request.decision_note = sanitize_manual_text(note)
    request.updated_at = now
    audit(
        db,
        actor,
        "access_revocation_request.approved",
        "access_revocation_request",
        request.id,
        f"Approved revocation request for {request.employee.email}",
        request_audit_metadata(request, {"self_action": actor.id == request.employee_id}),
    )
    publish_access_revocation_request_approved(db, request, actor)
    mark_pending_action(db, request, actor, note=note)
    return request


def reject_request(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
    *,
    note: str = "",
) -> AccessRevocationRequest:
    ensure_pending_approval(request)
    ensure_can_approve(actor, request)
    now = utc_now()
    request.status = AccessRevocationRequestStatus.REJECTED.value
    request.rejected_at = now
    request.rejected_by_id = actor.id
    request.decision_note = sanitize_manual_text(note)
    request.updated_at = now
    audit(
        db,
        actor,
        "access_revocation_request.rejected",
        "access_revocation_request",
        request.id,
        f"Rejected revocation request for {request.employee.email}",
        request_audit_metadata(request),
    )
    publish_access_revocation_request_rejected(db, request, actor)
    return request


def cancel_open_revoke_tasks_for_grant(
    db: Session,
    grant_id: str,
    actor: Employee,
    reason: str,
) -> int:
    tasks = list(
        db.scalars(
            select(ManualTask)
            .where(
                ManualTask.access_grant_id == grant_id,
                ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                ManualTask.status.in_(ACTIONABLE_TASK_STATUSES),
            )
        )
    )
    now = utc_now()
    for task in tasks:
        task.status = ManualTaskStatus.CANCELED.value
        task.canceled_at = now
        task.completed_by_id = actor.id
        task.evidence_note = sanitize_manual_text(reason)
        task.updated_at = now
        audit(
            db,
            actor,
            "manual_task.canceled",
            "manual_task",
            task.id,
            f"Canceled manual task: {task.title}",
            {
                "task_id": task.id,
                "access_grant_id": task.access_grant_id,
                "access_revocation_request_id": task.access_revocation_request_id,
                "reason": task.evidence_note,
            },
            category="manual_task",
        )
    return len(tasks)


def cancel_request(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
    *,
    note: str = "",
) -> AccessRevocationRequest:
    ensure_write_actor(actor)
    if request.status != AccessRevocationRequestStatus.PENDING_APPROVAL.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revocation request is not pending approval",
        )
    if actor.id == request.employee_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target cannot cancel own revocation request",
        )
    if actor.role != UserRole.SECURITY_ADMIN.value and actor.id not in {
        request.requester_id,
        request.service.owner_id,
    }:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot cancel this revocation request",
        )
    now = utc_now()
    request.status = AccessRevocationRequestStatus.CANCELED.value
    request.canceled_at = now
    request.canceled_by_id = actor.id
    request.decision_note = sanitize_manual_text(note)
    request.updated_at = now
    canceled_tasks = cancel_open_revoke_tasks_for_grant(
        db,
        request.access_grant_id,
        actor,
        note or "Revocation request canceled",
    )
    audit(
        db,
        actor,
        "access_revocation_request.canceled",
        "access_revocation_request",
        request.id,
        f"Canceled revocation request for {request.employee.email}",
        request_audit_metadata(request, {"canceled_tasks": canceled_tasks}),
    )
    publish_access_revocation_request_canceled(db, request, actor)
    return request


def finalize_request(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> AccessRevocationRequest:
    ensure_pending_action(request)
    note = sanitize_manual_text(evidence_note)
    reference = sanitize_manual_text(external_reference, max_length=300)
    try:
        with db.begin_nested():
            result = revoke_access_grant(
                db,
                request.access_grant,
                actor,
                note or revocation_reason(request),
                revocation_request=request,
            )
    except Exception:
        now = utc_now()
        request.status = AccessRevocationRequestStatus.FAILED.value
        request.failed_at = now
        request.evidence_note = note
        request.external_reference = reference
        request.updated_at = now
        audit(
            db,
            actor,
            "access_revocation_request.failed",
            "access_revocation_request",
            request.id,
            f"Failed revocation request for {request.employee.email}",
            request_audit_metadata(request),
        )
        publish_access_revocation_request_failed(db, request, actor)
        db.commit()
        raise

    now = utc_now()
    request.status = AccessRevocationRequestStatus.COMPLETED.value
    request.completed_at = now
    request.completed_by_id = actor.id
    request.evidence_note = note
    request.external_reference = reference
    request.updated_at = now
    audit(
        db,
        actor,
        "access_revocation_request.completed",
        "access_revocation_request",
        request.id,
        f"Completed revocation request for {request.employee.email}",
        request_audit_metadata(
            request,
            {
                "removed_secret_grants": result.removed_secret_grants,
                "self_action": actor.id == request.employee_id,
            },
        ),
    )
    publish_access_revocation_request_completed(db, request, actor)
    return request


def execute_request(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> AccessRevocationRequest:
    ensure_pending_action(request)
    ensure_can_execute(actor, request)
    if request.service.provisioning_type not in API_EXECUTION_PROVISIONING_TYPES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Revocation request requires manual task completion",
        )
    return finalize_request(
        db,
        request,
        actor,
        evidence_note=evidence_note,
        external_reference=external_reference,
    )


def complete_with_manual_task(
    db: Session,
    request: AccessRevocationRequest,
    task: ManualTask,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> AccessRevocationRequest:
    ensure_pending_action(request)
    ensure_can_execute(actor, request)
    if task.access_grant_id != request.access_grant_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Manual task is linked to a different access grant",
        )
    return finalize_request(
        db,
        request,
        actor,
        evidence_note=evidence_note,
        external_reference=external_reference,
    )


def complete_after_direct_revoke(
    db: Session,
    request: AccessRevocationRequest | None,
    actor: Employee,
    *,
    reason: str,
) -> AccessRevocationRequest | None:
    if request is None or request.status not in OPEN_REQUEST_STATUSES:
        return request
    now = utc_now()
    request.status = AccessRevocationRequestStatus.COMPLETED.value
    request.completed_at = now
    request.completed_by_id = actor.id
    request.evidence_note = sanitize_manual_text(reason)
    request.updated_at = now
    canceled_tasks = cancel_open_revoke_tasks_for_grant(
        db,
        request.access_grant_id,
        actor,
        "Completed by direct access grant revoke",
    )
    audit(
        db,
        actor,
        "access_revocation_request.completed",
        "access_revocation_request",
        request.id,
        f"Completed revocation request for {request.employee.email} by direct grant revoke",
        request_audit_metadata(request, {"direct_revoke": True, "canceled_tasks": canceled_tasks}),
    )
    publish_access_revocation_request_completed(db, request, actor)
    return request


def complete_open_requests_for_grant_after_offboarding(
    db: Session,
    grant: AccessGrant,
    actor: Employee,
    *,
    reason: str,
) -> int:
    requests = list(
        db.execute(
            select(AccessRevocationRequest)
            .where(
                AccessRevocationRequest.access_grant_id == grant.id,
                AccessRevocationRequest.status.in_(OPEN_REQUEST_STATUSES),
            )
            .options(*request_options())
        )
        .unique()
        .scalars()
    )
    for request in requests:
        now = utc_now()
        request.status = AccessRevocationRequestStatus.COMPLETED.value
        request.completed_at = now
        request.completed_by_id = actor.id
        request.evidence_note = sanitize_manual_text(reason)
        request.updated_at = now
        audit(
            db,
            actor,
            "access_revocation_request.completed",
            "access_revocation_request",
            request.id,
            f"Completed revocation request for {request.employee.email} during offboarding",
            request_audit_metadata(request, {"source": "offboarding"}),
        )
        publish_access_revocation_request_completed(db, request, actor)
    cancel_open_revoke_tasks_for_grant(db, grant.id, actor, reason)
    return len(requests)


def dashboard_revocation_request_counts(
    db: Session,
    user: Employee,
) -> DashboardRevocationRequestCounts:
    visible_requests = scope_revocation_requests(select(AccessRevocationRequest.id), user).subquery()
    base = (
        select(func.count())
        .select_from(AccessRevocationRequest)
        .join(visible_requests, AccessRevocationRequest.id == visible_requests.c.id)
    )
    pending_approval = (
        base.where(AccessRevocationRequest.status == AccessRevocationRequestStatus.PENDING_APPROVAL.value)
    )
    pending_action = (
        base.where(AccessRevocationRequest.status == AccessRevocationRequestStatus.PENDING_ACTION.value)
    )
    return DashboardRevocationRequestCounts(
        open_revocation_requests=db.scalar(
            base.where(AccessRevocationRequest.status.in_(OPEN_REQUEST_STATUSES))
        )
        or 0,
        revocation_requests_pending_approval=db.scalar(pending_approval) or 0,
        revocation_requests_pending_action=db.scalar(pending_action) or 0,
    )

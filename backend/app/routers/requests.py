from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload, selectinload

from app import access_revocation_requests
from app.access_grants import (
    OUTSTANDING_GRANT_STATUSES,
    ensure_future_expiry,
    ensure_request_not_expired,
    revoke_access_grant,
    scope_access_grants,
    utc_now,
)
from app.approval_policies import create_access_request_with_policy, submit_policy_decision
from app.audit import audit
from app.db import get_db
from app.models import (
    AccessGrant,
    AccessLevel,
    AccessRequest,
    AccessRevocationReasonCode,
    AccessRevocationSource,
    ApprovalDecision,
    ApprovalDecisionValue,
    Employee,
    EmployeeStatus,
    GrantStatus,
    RequestStatus,
    Service,
    UserRole,
)
from app.notifications import (
    publish_access_grant_pending_revocation,
    publish_access_request_expired,
)
from app.policies import can_manage_service, ensure_write_actor
from app.provisioning import cancel_provisioning_job
from app.schemas import (
    AccessExpirationProcessOut,
    AccessGrantOut,
    AccessGrantRevoke,
    AccessRequestCreate,
    AccessRequestDecision,
    AccessRequestOut,
)
from app.security import get_current_user

router = APIRouter(tags=["access"])

FULL_INVENTORY_ROLES = {
    UserRole.SECURITY_ADMIN.value,
    UserRole.AUDITOR.value,
    UserRole.HR.value,
}


def request_options():
    return (
        joinedload(AccessRequest.requester).joinedload(Employee.department),
        joinedload(AccessRequest.employee).joinedload(Employee.department),
        joinedload(AccessRequest.service).joinedload(Service.owner).joinedload(Employee.department),
        joinedload(AccessRequest.service).joinedload(Service.access_levels),
        joinedload(AccessRequest.access_level),
        joinedload(AccessRequest.decided_by).joinedload(Employee.department),
        joinedload(AccessRequest.completed_by).joinedload(Employee.department),
        selectinload(AccessRequest.approval_decisions)
        .joinedload(ApprovalDecision.actor)
        .joinedload(Employee.department),
    )


def grant_options():
    return (
        joinedload(AccessGrant.employee).joinedload(Employee.department),
        joinedload(AccessGrant.service).joinedload(Service.owner).joinedload(Employee.department),
        joinedload(AccessGrant.service).joinedload(Service.access_levels),
        joinedload(AccessGrant.access_level),
        joinedload(AccessGrant.revoked_by).joinedload(Employee.department),
    )


@router.get("/access-requests", response_model=list[AccessRequestOut])
def list_access_requests(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[AccessRequest]:
    statement = (
        scope_access_requests(select(AccessRequest), current_user)
        .options(*request_options())
        .order_by(AccessRequest.created_at.desc())
    )
    result = db.execute(statement)
    return list(result.unique().scalars())


def scope_access_requests(statement, user: Employee):
    if user.role in FULL_INVENTORY_ROLES:
        return statement
    owned_service_request = AccessRequest.service.has(Service.owner_id == user.id)
    if user.role == UserRole.MANAGER.value:
        return statement.where(
            or_(
                AccessRequest.employee_id == user.id,
                AccessRequest.employee.has(Employee.manager_id == user.id),
                owned_service_request,
            )
        )
    return statement.where(or_(AccessRequest.employee_id == user.id, owned_service_request))


def can_request_for_employee(user: Employee, employee: Employee) -> bool:
    if user.role in {UserRole.SECURITY_ADMIN.value, UserRole.HR.value}:
        return True
    if employee.id == user.id:
        return True
    return user.role == UserRole.MANAGER.value and employee.manager_id == user.id


def ensure_target_employee_active(employee: Employee) -> None:
    if employee.status != EmployeeStatus.ACTIVE.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Target employee is not active",
        )


@router.post("/access-requests", response_model=AccessRequestOut)
def create_access_request(
    payload: AccessRequestCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRequest:
    ensure_write_actor(current_user)
    employee = db.get(Employee, payload.employee_id)
    service = db.get(Service, payload.service_id)
    level = db.get(AccessLevel, payload.access_level_id)
    if employee is None or service is None or level is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    if level.service_id != service.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Access level mismatch")
    if not can_request_for_employee(current_user, employee):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot request for another employee")
    ensure_target_employee_active(employee)
    expires_at = ensure_future_expiry(payload.expires_at)

    access_request = create_access_request_with_policy(
        db,
        current_user,
        employee,
        service,
        level,
        payload.justification,
        expires_at,
    )
    db.commit()
    return get_request_or_404(db, access_request.id)


def get_request_or_404(db: Session, request_id: str) -> AccessRequest:
    access_request = db.scalar(
        select(AccessRequest).where(AccessRequest.id == request_id).options(*request_options())
    )
    if access_request is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access request not found")
    return access_request


def ensure_can_decide(user: Employee, access_request: AccessRequest) -> None:
    if not can_manage_service(user, access_request.service):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot decide this request")
    if access_request.requester_id == user.id or access_request.employee_id == user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot decide your own request")


@router.post("/access-requests/{request_id}/approve", response_model=AccessRequestOut)
def approve_request(
    request_id: str,
    payload: AccessRequestDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRequest:
    ensure_write_actor(current_user)
    access_request = get_request_or_404(db, request_id)
    if access_request.status != RequestStatus.PENDING.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Request is not pending")
    ensure_target_employee_active(access_request.employee)
    ensure_request_not_expired(access_request)
    finalized = submit_policy_decision(
        db,
        access_request,
        current_user,
        ApprovalDecisionValue.APPROVED.value,
        payload.note,
    )
    audit(
        db,
        current_user,
        "access_request.approved" if finalized else "access_request.approval_step_approved",
        "access_request",
        access_request.id,
        (
            f"Approved request for {access_request.employee.email}"
            if finalized
            else f"Approved policy step for {access_request.employee.email}"
        ),
        {
            "policy_name": access_request.policy_name,
            "policy_effect": access_request.policy_effect,
            "finalized": finalized,
        },
    )
    db.commit()
    return get_request_or_404(db, request_id)


@router.post("/access-requests/{request_id}/reject", response_model=AccessRequestOut)
def reject_request(
    request_id: str,
    payload: AccessRequestDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRequest:
    ensure_write_actor(current_user)
    access_request = get_request_or_404(db, request_id)
    if access_request.status != RequestStatus.PENDING.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Request is not pending")
    submit_policy_decision(
        db,
        access_request,
        current_user,
        ApprovalDecisionValue.REJECTED.value,
        payload.note,
    )
    audit(
        db,
        current_user,
        "access_request.rejected",
        "access_request",
        access_request.id,
        f"Rejected request for {access_request.employee.email}",
        {
            "policy_name": access_request.policy_name,
            "policy_effect": access_request.policy_effect,
        },
    )
    db.commit()
    return get_request_or_404(db, request_id)


@router.post("/access-requests/{request_id}/complete", response_model=AccessRequestOut)
def complete_request(
    request_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRequest:
    ensure_write_actor(current_user)
    access_request = get_request_or_404(db, request_id)
    ensure_can_decide(current_user, access_request)
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=(
            "Direct request completion is deprecated. "
            "Use /provisioning-jobs/{job_id}/run and /provisioning-jobs/{job_id}/complete."
        ),
    )


@router.get("/access-grants", response_model=list[AccessGrantOut])
def list_access_grants(
    status_filter: str | None = None,
    expiration_filter: str | None = None,
    within_days: int = Query(7, ge=1, le=365),
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[AccessGrant]:
    statement = (
        scope_access_grants(select(AccessGrant), current_user)
        .options(*grant_options())
        .order_by(AccessGrant.granted_at.desc())
    )
    if status_filter:
        statement = statement.where(AccessGrant.status == status_filter)
    if expiration_filter:
        now = utc_now()
        if expiration_filter == "temporary":
            statement = statement.where(AccessGrant.expires_at.is_not(None))
        elif expiration_filter == "permanent":
            statement = statement.where(AccessGrant.expires_at.is_(None))
        elif expiration_filter == "expiring":
            statement = statement.where(
                AccessGrant.status == GrantStatus.ACTIVE.value,
                AccessGrant.expires_at.is_not(None),
                AccessGrant.expires_at > now,
                AccessGrant.expires_at <= now + timedelta(days=within_days),
            )
        elif expiration_filter == "expired":
            statement = statement.where(
                AccessGrant.status == GrantStatus.ACTIVE.value,
                AccessGrant.expires_at.is_not(None),
                AccessGrant.expires_at <= now,
            )
        elif expiration_filter == GrantStatus.PENDING_REVOCATION.value:
            statement = statement.where(AccessGrant.status == GrantStatus.PENDING_REVOCATION.value)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported expiration filter",
            )
    result = db.execute(statement)
    return list(result.unique().scalars())


def process_scope_grants(statement, user: Employee):
    if user.role == UserRole.SECURITY_ADMIN.value:
        return statement
    return statement.where(AccessGrant.service.has(Service.owner_id == user.id))


def process_scope_requests(statement, user: Employee):
    if user.role == UserRole.SECURITY_ADMIN.value:
        return statement
    return statement.where(AccessRequest.service.has(Service.owner_id == user.id))


def ensure_can_process_expirations(db: Session, user: Employee) -> None:
    ensure_write_actor(user)
    if user.role == UserRole.SECURITY_ADMIN.value:
        return
    owned_service_id = db.scalar(select(Service.id).where(Service.owner_id == user.id))
    if owned_service_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot process access expirations",
        )


@router.post("/access-expirations/process", response_model=AccessExpirationProcessOut)
def process_access_expirations(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessExpirationProcessOut:
    ensure_can_process_expirations(db, current_user)
    now = utc_now()

    expired_grants = list(
        db.execute(
            process_scope_grants(select(AccessGrant), current_user)
            .where(
                AccessGrant.status == GrantStatus.ACTIVE.value,
                AccessGrant.expires_at.is_not(None),
                AccessGrant.expires_at <= now,
            )
            .options(*grant_options())
        )
        .unique()
        .scalars()
    )
    expired_requests = list(
        db.execute(
            process_scope_requests(select(AccessRequest), current_user)
            .where(
                AccessRequest.status.in_((RequestStatus.PENDING.value, RequestStatus.APPROVED.value)),
                AccessRequest.expires_at.is_not(None),
                AccessRequest.expires_at <= now,
            )
            .options(*request_options(), joinedload(AccessRequest.provisioning_job))
        )
        .unique()
        .scalars()
    )

    processed_grant_ids: list[str] = []
    expired_request_ids: list[str] = []
    canceled_job_ids: list[str] = []
    for grant in expired_grants:
        revocation_request = access_revocation_requests.create_or_reuse_pending_action_request(
            db,
            grant=grant,
            actor=current_user,
            source=AccessRevocationSource.EXPIRATION.value,
            reason_code=AccessRevocationReasonCode.EXPIRED.value,
            reason_note="Temporary access expired.",
        )
        processed_grant_ids.append(grant.id)
        audit(
            db,
            current_user,
            "access_grant.expiration_processed",
            "access_grant",
            grant.id,
            f"Marked expired {grant.service.name} access for {grant.employee.email} pending revocation",
            {
                "service_id": grant.service_id,
                "access_level_id": grant.access_level_id,
                "request_id": grant.request_id,
                "revocation_request_id": revocation_request.id,
                "expires_at": grant.expires_at.isoformat() if grant.expires_at else None,
            },
        )
        publish_access_grant_pending_revocation(db, grant, current_user)

    for access_request in expired_requests:
        previous_status = access_request.status
        access_request.status = RequestStatus.REJECTED.value
        access_request.decision_note = "Expired before provisioning."
        access_request.decided_by_id = current_user.id
        access_request.decided_at = now
        expired_request_ids.append(access_request.id)
        job = access_request.provisioning_job
        if job is not None and cancel_provisioning_job(
            db,
            job,
            current_user,
            f"Canceled because temporary access request {access_request.id} expired",
        ):
            canceled_job_ids.append(job.id)
        audit(
            db,
            current_user,
            "access_request.expired",
            "access_request",
            access_request.id,
            f"Expired {previous_status} request for {access_request.employee.email}",
            {
                "previous_status": previous_status,
                "service_id": access_request.service_id,
                "access_level_id": access_request.access_level_id,
                "expires_at": access_request.expires_at.isoformat() if access_request.expires_at else None,
            },
        )
        publish_access_request_expired(db, access_request, current_user)

    audit(
        db,
        current_user,
        "access_expirations.processed",
        "access_expiration",
        "process",
        (
            f"Processed access expirations: {len(processed_grant_ids)} grants, "
            f"{len(expired_request_ids)} requests, {len(canceled_job_ids)} jobs canceled"
        ),
        {
            "grant_ids": processed_grant_ids,
            "request_ids": expired_request_ids,
            "job_ids": canceled_job_ids,
        },
    )
    db.commit()
    return AccessExpirationProcessOut(
        processed_at=now,
        processed_grants=len(processed_grant_ids),
        expired_requests=len(expired_request_ids),
        canceled_jobs=len(canceled_job_ids),
        grant_ids=processed_grant_ids,
        request_ids=expired_request_ids,
        job_ids=canceled_job_ids,
    )


def get_grant_or_404(db: Session, grant_id: str, user: Employee) -> AccessGrant:
    grant = db.scalar(
        scope_access_grants(select(AccessGrant), user)
        .where(AccessGrant.id == grant_id)
        .options(*grant_options())
    )
    if grant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access grant not found")
    return grant


@router.post("/access-grants/{grant_id}/revoke", response_model=AccessGrantOut)
def revoke_grant(
    grant_id: str,
    payload: AccessGrantRevoke,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessGrant:
    ensure_write_actor(current_user)
    grant = get_grant_or_404(db, grant_id, current_user)
    if not can_manage_service(current_user, grant.service):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot revoke this access grant")
    if grant.status not in OUTSTANDING_GRANT_STATUSES:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Access grant is not active or pending revocation")
    reason = payload.reason.strip()
    if not reason:
        raise HTTPException(status_code=422, detail="reason is required")
    open_request = access_revocation_requests.open_request_for_grant(db, grant.id)
    revoke_access_grant(db, grant, current_user, reason, revocation_request=open_request)
    access_revocation_requests.complete_after_direct_revoke(
        db,
        open_request,
        current_user,
        reason=reason,
    )
    db.commit()
    return get_grant_or_404(db, grant_id, current_user)

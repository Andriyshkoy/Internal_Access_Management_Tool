from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.access_grants import OUTSTANDING_GRANT_STATUSES, ensure_request_not_expired
from app.audit import audit
from app.models import (
    AccessGrant,
    AccessRequest,
    ApprovalDecision,
    Employee,
    EmployeeStatus,
    GrantStatus,
    ProvisioningJob,
    ProvisioningStatus,
    ProvisioningType,
    RequestStatus,
    SecretAccessGrant,
    SecretRecord,
    Service,
    UserRole,
    new_id,
)
from app.notifications import (
    publish_provisioning_canceled_offboarding,
    publish_provisioning_completed,
    publish_provisioning_job_created,
    publish_provisioning_waiting,
)
from app.policies import can_manage_service, ensure_write_actor

FULL_INVENTORY_ROLES = {
    UserRole.SECURITY_ADMIN.value,
    UserRole.AUDITOR.value,
    UserRole.HR.value,
}

TERMINAL_JOB_STATUSES = {
    ProvisioningStatus.COMPLETED.value,
    ProvisioningStatus.FAILED.value,
    ProvisioningStatus.CANCELED.value,
}

WAITING_JOB_STATUSES = {
    ProvisioningStatus.WAITING_MANUAL.value,
    ProvisioningStatus.WAITING_INVITE.value,
}


def provisioning_job_options():
    return (
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.requester)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.employee)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.service)
        .joinedload(Service.access_levels),
        joinedload(ProvisioningJob.access_request).joinedload(AccessRequest.access_level),
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.decided_by)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.completed_by)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.access_request)
        .selectinload(AccessRequest.approval_decisions)
        .joinedload(ApprovalDecision.actor)
        .joinedload(Employee.department),
        joinedload(ProvisioningJob.created_by).joinedload(Employee.department),
        joinedload(ProvisioningJob.ran_by).joinedload(Employee.department),
        joinedload(ProvisioningJob.completed_by).joinedload(Employee.department),
        joinedload(ProvisioningJob.canceled_by).joinedload(Employee.department),
    )


def scope_provisioning_jobs(statement, user: Employee):
    if user.role in FULL_INVENTORY_ROLES:
        return statement
    owned_service_job = ProvisioningJob.access_request.has(
        AccessRequest.service.has(Service.owner_id == user.id)
    )
    if user.role == UserRole.MANAGER.value:
        return statement.where(
            or_(
                ProvisioningJob.access_request.has(AccessRequest.employee_id == user.id),
                ProvisioningJob.access_request.has(
                    AccessRequest.employee.has(Employee.manager_id == user.id)
                ),
                owned_service_job,
            )
        )
    return statement.where(
        or_(
            ProvisioningJob.access_request.has(AccessRequest.employee_id == user.id),
            owned_service_job,
        )
    )


def get_visible_job_or_404(db: Session, job_id: str, user: Employee) -> ProvisioningJob:
    job = db.scalar(
        scope_provisioning_jobs(select(ProvisioningJob), user)
        .where(ProvisioningJob.id == job_id)
        .options(*provisioning_job_options())
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Provisioning job not found")
    return job


def get_job_for_request(db: Session, request_id: str) -> ProvisioningJob | None:
    return db.scalar(
        select(ProvisioningJob)
        .where(ProvisioningJob.request_id == request_id)
        .options(*provisioning_job_options())
    )


def normalize_provisioning_type(value: str | None) -> str:
    try:
        return ProvisioningType(value or ProvisioningType.MANUAL.value).value
    except ValueError:
        return ProvisioningType.MANUAL.value


def sanitized_config(config: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(config, dict):
        return {}
    return dict(config)


def create_job_for_request(
    db: Session,
    access_request: AccessRequest,
    actor: Employee | None,
    notify: bool = True,
) -> ProvisioningJob:
    existing = db.scalar(select(ProvisioningJob).where(ProvisioningJob.request_id == access_request.id))
    if existing is not None:
        return existing

    provisioning_type = normalize_provisioning_type(access_request.service.provisioning_type)
    job = ProvisioningJob(
        request_id=access_request.id,
        provisioning_type=provisioning_type,
        provisioning_config=sanitized_config(access_request.service.provisioning_config),
        created_by_id=actor.id if actor else None,
    )
    db.add(job)
    db.flush()
    audit(
        db,
        actor,
        "provisioning.job_created",
        "provisioning_job",
        job.id,
        f"Created {provisioning_type} provisioning job for request {access_request.id}",
        {"request_id": access_request.id, "provisioning_type": provisioning_type},
    )
    if notify:
        publish_provisioning_job_created(db, job, actor)
    return job


def ensure_can_mutate_job(user: Employee, job: ProvisioningJob) -> None:
    ensure_write_actor(user)
    access_request = job.access_request
    if not can_manage_service(user, access_request.service):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot provision this service")
    if access_request.requester_id == user.id or access_request.employee_id == user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot provision your own request",
        )


def ensure_request_ready(job: ProvisioningJob) -> None:
    if job.access_request.status != RequestStatus.APPROVED.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Access request is not approved")


def ensure_target_active(job: ProvisioningJob) -> None:
    if job.access_request.employee.status != EmployeeStatus.ACTIVE.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Target employee is not active",
        )


def ensure_no_outstanding_grant(db: Session, job: ProvisioningJob) -> None:
    access_request = job.access_request
    existing_grant = db.scalar(
        select(AccessGrant).where(
            AccessGrant.employee_id == access_request.employee_id,
            AccessGrant.service_id == access_request.service_id,
            AccessGrant.access_level_id == access_request.access_level_id,
            AccessGrant.status.in_(OUTSTANDING_GRANT_STATUSES),
        )
    )
    if existing_grant is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Active grant already exists")


def ensure_no_active_grant(db: Session, job: ProvisioningJob) -> None:
    ensure_no_outstanding_grant(db, job)


def append_run_log(job: ProvisioningJob, step: str, metadata: dict[str, Any] | None = None) -> None:
    log = list(job.run_log or [])
    log.append(
        {
            "step": step,
            "at": datetime.now(timezone.utc).isoformat(),
            **(metadata or {}),
        }
    )
    job.run_log = log


def touch_job(job: ProvisioningJob) -> None:
    job.updated_at = datetime.now(timezone.utc)


def audit_job_run(
    db: Session,
    actor: Employee,
    job: ProvisioningJob,
    summary: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    audit(
        db,
        actor,
        "provisioning.job_run",
        "provisioning_job",
        job.id,
        summary,
        {
            "request_id": job.request_id,
            "status": job.status,
            "provisioning_type": job.provisioning_type,
            **(metadata or {}),
        },
    )


def active_grant_integrity_error(exc: IntegrityError) -> bool:
    message = str(exc.orig).lower()
    return (
        "uq_access_grants_active_identity" in message
        or (
            "access_grants" in message
            and "employee_id" in message
            and "service_id" in message
            and "access_level_id" in message
        )
    )


def commit_provisioning_mutation(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        if active_grant_integrity_error(exc):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Active grant already exists",
            ) from exc
        raise


def configured_secret_ids(config: dict[str, Any]) -> list[str]:
    raw_items = config.get("secret_ids") or config.get("secrets") or []
    if not isinstance(raw_items, list):
        return []
    secret_ids: list[str] = []
    for item in raw_items:
        if isinstance(item, str):
            secret_ids.append(item)
        elif isinstance(item, dict) and isinstance(item.get("id"), str):
            secret_ids.append(item["id"])
    return list(dict.fromkeys(secret_ids))


def grant_configured_secret_access(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
    access_grant: AccessGrant,
) -> int:
    if job.provisioning_type != ProvisioningType.VAULT.value:
        return 0

    secret_ids = configured_secret_ids(job.provisioning_config or {})
    if not secret_ids:
        return 0

    access_request = job.access_request
    records = list(db.scalars(select(SecretRecord).where(SecretRecord.id.in_(secret_ids))))
    records_by_id = {record.id: record for record in records}
    missing_ids = set(secret_ids) - set(records_by_id)
    wrong_service_ids = {
        record.id for record in records if record.service_id != access_request.service_id
    }
    if missing_ids or wrong_service_ids:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Provisioning config references invalid secrets",
        )

    granted_count = 0
    for secret_id in secret_ids:
        existing = db.scalar(
            select(SecretAccessGrant).where(
                SecretAccessGrant.secret_id == secret_id,
                SecretAccessGrant.employee_id == access_request.employee_id,
            )
        )
        if existing is not None:
            existing.can_reveal = True
            existing.access_grant_id = access_grant.id
            existing.expires_at = access_grant.expires_at
            continue
        db.add(
            SecretAccessGrant(
                secret_id=secret_id,
                employee_id=access_request.employee_id,
                granted_by_id=actor.id,
                access_grant_id=access_grant.id,
                expires_at=access_grant.expires_at,
            )
        )
        granted_count += 1
        audit(
            db,
            actor,
            "vault.secret_access_granted",
            "secret",
            secret_id,
            f"Granted vault access for {access_request.employee.email}",
            {
                "request_id": access_request.id,
                "job_id": job.id,
                "service_id": access_request.service_id,
                "access_grant_id": access_grant.id,
            },
        )
    return granted_count


def complete_job_success(db: Session, job: ProvisioningJob, actor: Employee) -> ProvisioningJob:
    ensure_request_ready(job)
    ensure_target_active(job)
    ensure_request_not_expired(job.access_request)
    ensure_no_active_grant(db, job)

    now = datetime.now(timezone.utc)
    access_request = job.access_request
    access_request.status = RequestStatus.COMPLETED.value
    access_request.completed_by_id = actor.id
    access_request.completed_at = now

    grant = AccessGrant(
        id=new_id(),
        request_id=access_request.id,
        employee_id=access_request.employee_id,
        service_id=access_request.service_id,
        access_level_id=access_request.access_level_id,
        granted_by_id=actor.id,
        status=GrantStatus.ACTIVE.value,
        reason=access_request.justification,
        expires_at=access_request.expires_at,
    )
    db.add(grant)
    secret_grants = grant_configured_secret_access(db, job, actor, grant)

    job.status = ProvisioningStatus.COMPLETED.value
    job.completed_by_id = actor.id
    job.completed_at = now
    job.started_at = job.started_at or now
    job.ran_by_id = job.ran_by_id or actor.id
    touch_job(job)
    append_run_log(job, "grant_created", {"secret_grants": secret_grants})

    audit(
        db,
        actor,
        "access_request.completed",
        "access_request",
        access_request.id,
        f"Provisioned {access_request.service.name} for {access_request.employee.email}",
        {"job_id": job.id, "provisioning_type": job.provisioning_type},
    )
    audit(
        db,
        actor,
        "provisioning.job_completed",
        "provisioning_job",
        job.id,
        f"Completed provisioning job for request {access_request.id}",
        {"request_id": access_request.id, "secret_grants": secret_grants},
    )
    publish_provisioning_completed(db, job, actor)
    return job


def run_provisioning_job(db: Session, job: ProvisioningJob, actor: Employee) -> ProvisioningJob:
    ensure_can_mutate_job(actor, job)
    if job.status != ProvisioningStatus.PENDING.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Provisioning job is not pending")
    ensure_request_ready(job)
    ensure_target_active(job)
    ensure_request_not_expired(job.access_request)

    now = datetime.now(timezone.utc)
    job.started_at = now
    job.ran_by_id = actor.id
    touch_job(job)

    if job.provisioning_type == ProvisioningType.API_MOCK.value:
        append_run_log(job, "api_mock_provisioned")
        audit_job_run(
            db,
            actor,
            job,
            "Ran api_mock provisioning job; auto-completing",
            {"auto_complete": True, "status": ProvisioningStatus.COMPLETED.value},
        )
        return complete_job_success(db, job, actor)
    if job.provisioning_type == ProvisioningType.MANUAL.value:
        job.status = ProvisioningStatus.WAITING_MANUAL.value
        append_run_log(job, "manual_task_created")
    elif job.provisioning_type == ProvisioningType.INVITE.value:
        job.status = ProvisioningStatus.WAITING_INVITE.value
        append_run_log(job, "invite_sent")
    elif job.provisioning_type == ProvisioningType.HYBRID.value:
        job.status = ProvisioningStatus.WAITING_MANUAL.value
        append_run_log(job, "api_mock_step_completed")
        append_run_log(job, "manual_task_created")
    elif job.provisioning_type == ProvisioningType.VAULT.value:
        append_run_log(job, "vault_access_prepared")
        audit_job_run(
            db,
            actor,
            job,
            "Ran vault provisioning job; auto-completing",
            {"auto_complete": True, "status": ProvisioningStatus.COMPLETED.value},
        )
        return complete_job_success(db, job, actor)
    else:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Unsupported provisioning type")

    audit_job_run(db, actor, job, f"Ran provisioning job; waiting in {job.status}")
    publish_provisioning_waiting(db, job, actor)
    from app.manual_tasks import create_task_for_provisioning_job

    create_task_for_provisioning_job(db, job, actor)
    return job


def complete_provisioning_job(db: Session, job: ProvisioningJob, actor: Employee) -> ProvisioningJob:
    ensure_can_mutate_job(actor, job)
    ensure_request_ready(job)
    ensure_target_active(job)
    ensure_request_not_expired(job.access_request)

    if job.provisioning_type == ProvisioningType.VAULT.value and job.status == ProvisioningStatus.PENDING.value:
        job.started_at = datetime.now(timezone.utc)
        job.ran_by_id = actor.id
        append_run_log(job, "vault_access_prepared")
        audit_job_run(
            db,
            actor,
            job,
            "Ran vault provisioning job; auto-completing",
            {"auto_complete": True, "status": ProvisioningStatus.COMPLETED.value},
        )
        return complete_job_success(db, job, actor)

    if job.status not in WAITING_JOB_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Provisioning job is not waiting for completion",
        )

    return complete_job_success(db, job, actor)


def cancel_provisioning_job(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
    reason: str,
) -> bool:
    if job.status in TERMINAL_JOB_STATUSES:
        return False
    now = datetime.now(timezone.utc)
    previous_status = job.status
    job.status = ProvisioningStatus.CANCELED.value
    job.canceled_by_id = actor.id
    job.canceled_at = now
    job.failure_reason = reason
    touch_job(job)
    append_run_log(job, "job_canceled", {"previous_status": previous_status, "reason": reason})
    audit(
        db,
        actor,
        "provisioning.job_canceled",
        "provisioning_job",
        job.id,
        reason,
        {"request_id": job.request_id, "previous_status": previous_status},
    )
    if "offboarding" in reason.lower():
        publish_provisioning_canceled_offboarding(db, job, actor)
    from app.manual_tasks import cancel_open_tasks_for_provisioning_job

    cancel_open_tasks_for_provisioning_job(db, job, actor, reason)
    return True


def cancel_open_jobs_for_employee(db: Session, employee: Employee, actor: Employee) -> list[ProvisioningJob]:
    result = db.execute(
        select(ProvisioningJob)
        .join(ProvisioningJob.access_request)
        .where(
            AccessRequest.employee_id == employee.id,
            ~ProvisioningJob.status.in_(TERMINAL_JOB_STATUSES),
        )
        .options(*provisioning_job_options())
    )
    jobs = list(result.unique().scalars())
    canceled: list[ProvisioningJob] = []
    for job in jobs:
        if cancel_provisioning_job(
            db,
            job,
            actor,
            f"Canceled during offboarding for {employee.email}",
        ):
            canceled.append(job)
    return canceled

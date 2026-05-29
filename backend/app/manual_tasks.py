from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.access_grants import revoke_access_grant
from app.audit import audit
from app.models import (
    AccessGrant,
    AccessRequest,
    AccessReviewItem,
    AccessRevocationRequest,
    Employee,
    EmployeeStatus,
    GrantStatus,
    ManualTask,
    ManualTaskPriority,
    ManualTaskStatus,
    ManualTaskType,
    ProvisioningJob,
    ProvisioningStatus,
    ProvisioningType,
    SecretRecord,
    Service,
    UserRole,
    new_id,
)
from app.notifications import (
    publish_manual_task_assigned,
    publish_manual_task_canceled,
    publish_manual_task_completed,
    publish_manual_task_escalated,
    publish_manual_task_rejected,
)
from app.policies import ensure_write_actor
from app.provisioning import active_grant_integrity_error, complete_provisioning_job

ACTIONABLE_TASK_STATUSES = {
    ManualTaskStatus.OPEN.value,
    ManualTaskStatus.IN_PROGRESS.value,
    ManualTaskStatus.ESCALATED.value,
}
TERMINAL_TASK_STATUSES = {
    ManualTaskStatus.COMPLETED.value,
    ManualTaskStatus.REJECTED.value,
    ManualTaskStatus.CANCELED.value,
}
MANUAL_REVOCATION_PROVISIONING_TYPES = {
    ProvisioningType.MANUAL.value,
    ProvisioningType.INVITE.value,
    ProvisioningType.HYBRID.value,
}
MANUAL_TASK_TEXT_LIMIT = 2000
MANUAL_TASK_REFERENCE_LIMIT = 300
SENSITIVE_TEXT_RE = re.compile(
    r"(?i)\b(password|passcode|token|secret|api[_-]?key|client[_-]?secret|"
    r"provisioning[_-]?config|credential|value)\b\s*[:=]\s*([^\s,;]+)"
)


@dataclass(frozen=True)
class ManualTaskDashboardCounts:
    open_manual_tasks: int
    overdue_manual_tasks: int
    my_manual_tasks: int


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def truncate_text(value: str, max_length: int) -> str:
    return value[:max_length]


def sanitize_manual_text(value: str | None, *, max_length: int = MANUAL_TASK_TEXT_LIMIT) -> str:
    text = (value or "").strip()
    text = SENSITIVE_TEXT_RE.sub(lambda match: f"{match.group(1)}=[redacted]", text)
    text = re.sub(
        r"(?i)\bprovisioning[_-]?config\b",
        "provisioning_config[redacted]",
        text,
    )
    return truncate_text(text, max_length)


def normalize_task_type(value: str | ManualTaskType) -> str:
    try:
        return ManualTaskType(value).value
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported manual task type",
        ) from exc


def normalize_task_status(value: str | ManualTaskStatus) -> str:
    try:
        return ManualTaskStatus(value).value
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported manual task status",
        ) from exc


def normalize_task_priority(value: str | ManualTaskPriority | None) -> str:
    try:
        return ManualTaskPriority(value or ManualTaskPriority.MEDIUM.value).value
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported manual task priority",
        ) from exc


def manual_task_options():
    return (
        joinedload(ManualTask.assignee).joinedload(Employee.department),
        joinedload(ManualTask.created_by).joinedload(Employee.department),
        joinedload(ManualTask.completed_by).joinedload(Employee.department),
        joinedload(ManualTask.access_request)
        .joinedload(AccessRequest.requester)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_request)
        .joinedload(AccessRequest.employee)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_request)
        .joinedload(AccessRequest.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_request).joinedload(AccessRequest.access_level),
        joinedload(ManualTask.provisioning_job)
        .joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.requester)
        .joinedload(Employee.department),
        joinedload(ManualTask.provisioning_job)
        .joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.employee)
        .joinedload(Employee.department),
        joinedload(ManualTask.provisioning_job)
        .joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ManualTask.provisioning_job)
        .joinedload(ProvisioningJob.access_request)
        .joinedload(AccessRequest.access_level),
        joinedload(ManualTask.access_grant).joinedload(AccessGrant.employee).joinedload(Employee.department),
        joinedload(ManualTask.access_grant)
        .joinedload(AccessGrant.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_grant).joinedload(AccessGrant.access_level),
        joinedload(ManualTask.access_review_item)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.employee)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_review_item)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_review_item).joinedload(AccessReviewItem.reviewer),
        joinedload(ManualTask.access_revocation_request)
        .joinedload(AccessRevocationRequest.employee)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_revocation_request)
        .joinedload(AccessRevocationRequest.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        joinedload(ManualTask.access_revocation_request)
        .joinedload(AccessRevocationRequest.access_level),
        joinedload(ManualTask.access_revocation_request)
        .joinedload(AccessRevocationRequest.access_grant)
        .joinedload(AccessGrant.employee)
        .joinedload(Employee.department),
        joinedload(ManualTask.secret).joinedload(SecretRecord.owner).joinedload(Employee.department),
        joinedload(ManualTask.secret)
        .joinedload(SecretRecord.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
    )


def service_owner_filter(user: Employee):
    return or_(
        ManualTask.access_request.has(AccessRequest.service.has(Service.owner_id == user.id)),
        ManualTask.provisioning_job.has(
            ProvisioningJob.access_request.has(
                AccessRequest.service.has(Service.owner_id == user.id)
            )
        ),
        ManualTask.access_grant.has(AccessGrant.service.has(Service.owner_id == user.id)),
        ManualTask.access_review_item.has(
            AccessReviewItem.grant.has(AccessGrant.service.has(Service.owner_id == user.id))
        ),
        ManualTask.access_revocation_request.has(
            AccessRevocationRequest.service.has(Service.owner_id == user.id)
        ),
        ManualTask.secret.has(SecretRecord.service.has(Service.owner_id == user.id)),
    )


def manager_filter(user: Employee):
    return or_(
        ManualTask.access_request.has(AccessRequest.employee.has(Employee.manager_id == user.id)),
        ManualTask.provisioning_job.has(
            ProvisioningJob.access_request.has(
                AccessRequest.employee.has(Employee.manager_id == user.id)
            )
        ),
        ManualTask.access_grant.has(AccessGrant.employee.has(Employee.manager_id == user.id)),
        ManualTask.access_review_item.has(
            AccessReviewItem.grant.has(AccessGrant.employee.has(Employee.manager_id == user.id))
        ),
        ManualTask.access_revocation_request.has(
            AccessRevocationRequest.employee.has(Employee.manager_id == user.id)
        ),
    )


def scope_manual_tasks(statement, user: Employee):
    if user.role in {UserRole.SECURITY_ADMIN.value, UserRole.AUDITOR.value}:
        return statement
    criteria = [
        ManualTask.assignee_id == user.id,
        service_owner_filter(user),
    ]
    if user.role == UserRole.MANAGER.value:
        criteria.append(manager_filter(user))
    return statement.where(or_(*criteria))


def get_task_or_404(db: Session, task_id: str, user: Employee) -> ManualTask:
    task = db.scalar(
        scope_manual_tasks(select(ManualTask), user)
        .where(ManualTask.id == task_id)
        .options(*manual_task_options())
        .execution_options(populate_existing=True)
    )
    if task is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Manual task not found")
    return task


def linked_request(task: ManualTask) -> AccessRequest | None:
    if task.access_request is not None:
        return task.access_request
    if task.provisioning_job is not None:
        return task.provisioning_job.access_request
    return None


def linked_grant(task: ManualTask) -> AccessGrant | None:
    if task.access_grant is not None:
        return task.access_grant
    if task.access_review_item is not None:
        return task.access_review_item.grant
    if task.access_revocation_request is not None:
        return task.access_revocation_request.access_grant
    return None


def user_owns_linked_service(user: Employee, task: ManualTask) -> bool:
    request = linked_request(task)
    if request is not None and request.service.owner_id == user.id:
        return True
    grant = linked_grant(task)
    if grant is not None and grant.service.owner_id == user.id:
        return True
    if task.secret is not None and task.secret.service.owner_id == user.id:
        return True
    return False


def user_manages_linked_target(user: Employee, task: ManualTask) -> bool:
    if user.role != UserRole.MANAGER.value:
        return False
    request = linked_request(task)
    if request is not None and request.employee.manager_id == user.id:
        return True
    grant = linked_grant(task)
    return grant is not None and grant.employee.manager_id == user.id


def can_mutate_task(user: Employee, task: ManualTask) -> bool:
    if user.role == UserRole.SECURITY_ADMIN.value:
        return True
    if user.role == UserRole.AUDITOR.value:
        return False
    return task.assignee_id == user.id or user_owns_linked_service(user, task) or user_manages_linked_target(user, task)


def ensure_can_mutate_task(user: Employee, task: ManualTask) -> None:
    ensure_write_actor(user)
    if not can_mutate_task(user, task):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot mutate this manual task")


def ensure_actionable(task: ManualTask) -> None:
    if task.status not in ACTIONABLE_TASK_STATUSES:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Manual task is not actionable")


def ensure_not_terminalizing_linked_revocation_task(task: ManualTask) -> None:
    if (
        task.task_type == ManualTaskType.REVOKE_ACCESS.value
        and task.access_revocation_request_id is not None
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Linked revocation manual tasks must be completed or escalated",
        )


def task_priority_for_service(service: Service | None) -> str:
    if service is None:
        return ManualTaskPriority.MEDIUM.value
    try:
        return ManualTaskPriority(service.criticality).value
    except ValueError:
        return ManualTaskPriority.MEDIUM.value


def create_manual_task(
    db: Session,
    *,
    task_type: str | ManualTaskType,
    title: str,
    description: str = "",
    priority: str | ManualTaskPriority | None = None,
    due_at: datetime | None = None,
    assignee_id: str | None = None,
    created_by_id: str | None = None,
    provisioning_job_id: str | None = None,
    access_request_id: str | None = None,
    access_grant_id: str | None = None,
    access_review_item_id: str | None = None,
    access_revocation_request_id: str | None = None,
    lifecycle_plan_id: str | None = None,
    secret_id: str | None = None,
    dedupe_key: str | None = None,
    actor: Employee | None = None,
    notify: bool = True,
) -> ManualTask:
    normalized_dedupe_key = sanitize_manual_text(dedupe_key, max_length=240) if dedupe_key else None
    if normalized_dedupe_key:
        existing = db.scalar(
            select(ManualTask)
            .where(ManualTask.dedupe_key == normalized_dedupe_key)
            .options(*manual_task_options())
        )
        if existing is not None:
            if access_revocation_request_id and existing.access_revocation_request_id is None:
                existing.access_revocation_request_id = access_revocation_request_id
                existing.updated_at = utc_now()
                db.flush()
            return existing

    task = ManualTask(
        id=new_id(),
        task_type=normalize_task_type(task_type),
        status=ManualTaskStatus.OPEN.value,
        priority=normalize_task_priority(priority),
        title=sanitize_manual_text(title, max_length=200),
        description=sanitize_manual_text(description, max_length=4000),
        due_at=normalize_utc(due_at),
        assignee_id=assignee_id,
        created_by_id=created_by_id,
        provisioning_job_id=provisioning_job_id,
        access_request_id=access_request_id,
        access_grant_id=access_grant_id,
        access_review_item_id=access_review_item_id,
        access_revocation_request_id=access_revocation_request_id,
        lifecycle_plan_id=lifecycle_plan_id,
        secret_id=secret_id,
        dedupe_key=normalized_dedupe_key,
    )
    db.add(task)
    db.flush()

    audit(
        db,
        actor,
        "manual_task.assigned",
        "manual_task",
        task.id,
        f"Assigned manual task: {task.title}",
        task_audit_metadata(task),
        category="manual_task",
    )
    if notify:
        publish_manual_task_assigned(db, task, actor)
    return task


def provisioning_task_type(job: ProvisioningJob) -> str:
    if job.status == ProvisioningStatus.WAITING_INVITE.value or job.provisioning_type == ProvisioningType.INVITE.value:
        return ManualTaskType.VERIFY_INVITE.value
    return ManualTaskType.PROVISION_ACCESS.value


def create_task_for_provisioning_job(
    db: Session,
    job: ProvisioningJob,
    actor: Employee | None,
) -> ManualTask | None:
    if job.status not in {
        ProvisioningStatus.WAITING_MANUAL.value,
        ProvisioningStatus.WAITING_INVITE.value,
    }:
        return None
    if job.provisioning_type not in {
        ProvisioningType.MANUAL.value,
        ProvisioningType.INVITE.value,
        ProvisioningType.HYBRID.value,
    }:
        return None

    access_request = job.access_request
    task_type = provisioning_task_type(job)
    action_label = "Verify invite" if task_type == ManualTaskType.VERIFY_INVITE.value else "Provision access"
    return create_manual_task(
        db,
        task_type=task_type,
        title=f"{action_label}: {access_request.service.name} for {access_request.employee.email}",
        description=(
            f"{access_request.employee.full_name} needs {access_request.access_level.name} "
            f"access in {access_request.service.name}."
        ),
        priority=task_priority_for_service(access_request.service),
        due_at=access_request.expires_at,
        assignee_id=access_request.service.owner_id,
        created_by_id=actor.id if actor else job.created_by_id,
        provisioning_job_id=job.id,
        access_request_id=access_request.id,
        dedupe_key=f"provisioning_job:{job.id}:{task_type}",
        actor=actor,
    )


def manual_revocation_required(service: Service) -> bool:
    return service.provisioning_type in MANUAL_REVOCATION_PROVISIONING_TYPES


def eligible_revoke_task_assignee_id(db: Session, grant: AccessGrant) -> str | None:
    if grant.service.owner_id != grant.employee_id:
        return grant.service.owner_id
    return db.scalar(
        select(Employee.id)
        .where(
            Employee.role == UserRole.SECURITY_ADMIN.value,
            Employee.status == EmployeeStatus.ACTIVE.value,
            Employee.id != grant.employee_id,
        )
        .order_by(Employee.created_at.asc(), Employee.id.asc())
        .limit(1)
    )


def create_revoke_task_for_grant(
    db: Session,
    grant: AccessGrant,
    actor: Employee | None,
    *,
    source: str,
    access_review_item_id: str | None = None,
    access_revocation_request_id: str | None = None,
    lifecycle_plan_id: str | None = None,
    notify: bool = True,
) -> ManualTask | None:
    if grant.status != GrantStatus.PENDING_REVOCATION.value:
        return None
    if not manual_revocation_required(grant.service):
        return None
    existing_live_task = db.scalar(
        select(ManualTask)
        .where(
            ManualTask.access_grant_id == grant.id,
            ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
            ManualTask.status.in_(ACTIONABLE_TASK_STATUSES),
        )
        .options(*manual_task_options())
        .order_by(ManualTask.created_at.desc(), ManualTask.id.desc())
        .limit(1)
    )
    if existing_live_task is not None:
        if access_revocation_request_id and existing_live_task.access_revocation_request_id is None:
            existing_live_task.access_revocation_request_id = access_revocation_request_id
            existing_live_task.updated_at = utc_now()
            db.flush()
        if existing_live_task.assignee_id == grant.employee_id:
            existing_live_task.assignee_id = eligible_revoke_task_assignee_id(db, grant)
            existing_live_task.updated_at = utc_now()
            db.flush()
        return existing_live_task

    dedupe_key = f"revoke_access:{grant.id}"
    existing_base_task = db.scalar(
        select(ManualTask)
        .where(ManualTask.dedupe_key == dedupe_key)
        .options(*manual_task_options())
        .limit(1)
    )
    if existing_base_task is not None:
        request_scope = access_revocation_request_id or new_id()
        dedupe_key = f"revoke_access:{grant.id}:{request_scope}:{new_id()}"

    due_at = grant.expires_at
    if due_at is not None and normalize_utc(due_at) <= utc_now():
        due_at = utc_now()
    return create_manual_task(
        db,
        task_type=ManualTaskType.REVOKE_ACCESS,
        title=f"Revoke access: {grant.service.name} for {grant.employee.email}",
        description=(
            f"Manual revocation required for {grant.access_level.name} in "
            f"{grant.service.name}. Source: {source}."
        ),
        priority=task_priority_for_service(grant.service),
        due_at=due_at,
        assignee_id=eligible_revoke_task_assignee_id(db, grant),
        created_by_id=actor.id if actor else None,
        access_grant_id=grant.id,
        access_review_item_id=access_review_item_id,
        access_revocation_request_id=access_revocation_request_id,
        lifecycle_plan_id=lifecycle_plan_id,
        dedupe_key=dedupe_key,
        actor=actor,
        notify=notify,
    )


def cancel_open_tasks_for_provisioning_job(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
    reason: str,
) -> int:
    tasks = list(
        db.scalars(
            select(ManualTask)
            .where(
                ManualTask.provisioning_job_id == job.id,
                ManualTask.status.in_(ACTIONABLE_TASK_STATUSES),
            )
            .options(*manual_task_options())
        )
    )
    for task in tasks:
        task.status = ManualTaskStatus.CANCELED.value
        task.canceled_at = utc_now()
        task.completed_by_id = actor.id
        task.evidence_note = sanitize_manual_text(reason)
        task.updated_at = utc_now()
        audit(
            db,
            actor,
            "manual_task.canceled",
            "manual_task",
            task.id,
            f"Canceled manual task: {task.title}",
            task_audit_metadata(task, {"reason": task.evidence_note}),
            category="manual_task",
        )
        publish_manual_task_canceled(db, task, actor)
    return len(tasks)


def backfill_manual_tasks_for_waiting_jobs(db: Session) -> None:
    db.flush()
    jobs = list(
        db.scalars(
            select(ProvisioningJob)
            .where(
                ProvisioningJob.status.in_(
                    (
                        ProvisioningStatus.WAITING_MANUAL.value,
                        ProvisioningStatus.WAITING_INVITE.value,
                    )
                )
            )
            .options(
                joinedload(ProvisioningJob.access_request)
                .joinedload(AccessRequest.service)
                .joinedload(Service.owner),
                joinedload(ProvisioningJob.access_request).joinedload(AccessRequest.employee),
                joinedload(ProvisioningJob.access_request).joinedload(AccessRequest.access_level),
            )
        )
    )
    for job in jobs:
        create_task_for_provisioning_job(db, job, job.created_by)


def task_audit_metadata(task: ManualTask, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    metadata = {
        "task_id": task.id,
        "task_type": task.task_type,
        "task_status": task.status,
        "priority": task.priority,
        "assignee_id": task.assignee_id,
        "provisioning_job_id": task.provisioning_job_id,
        "access_request_id": task.access_request_id,
        "access_grant_id": task.access_grant_id,
        "access_review_item_id": task.access_review_item_id,
        "access_revocation_request_id": task.access_revocation_request_id,
        "lifecycle_plan_id": task.lifecycle_plan_id,
        "secret_id": task.secret_id,
        "external_reference": task.external_reference,
        "evidence_note": task.evidence_note,
        "escalation_reason": task.escalation_reason,
    }
    if extra:
        metadata.update(extra)
    return metadata


def update_task_completion_fields(
    task: ManualTask,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> None:
    now = utc_now()
    task.status = ManualTaskStatus.COMPLETED.value
    task.completed_by_id = actor.id
    task.completed_at = now
    task.evidence_note = sanitize_manual_text(evidence_note)
    task.external_reference = sanitize_manual_text(
        external_reference,
        max_length=MANUAL_TASK_REFERENCE_LIMIT,
    )
    task.updated_at = now


def ensure_secret_rotation_completed(task: ManualTask) -> None:
    if task.secret is None:
        return
    now = utc_now()
    due_at = task.secret.rotation_due_at
    if task.secret.rotation_required_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Secret rotation is still required in vault",
        )
    if due_at is not None and normalize_utc(due_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Secret rotation is overdue in vault",
        )


def complete_task(
    db: Session,
    task: ManualTask,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> ManualTask:
    ensure_can_mutate_task(actor, task)
    ensure_actionable(task)

    if task.task_type in {
        ManualTaskType.PROVISION_ACCESS.value,
        ManualTaskType.VERIFY_INVITE.value,
    }:
        if task.provisioning_job is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Manual task is not linked to a provisioning job",
            )
        complete_provisioning_job(db, task.provisioning_job, actor)
    elif task.task_type == ManualTaskType.REVOKE_ACCESS.value:
        if task.access_grant is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Manual task is not linked to an access grant",
            )
        if task.access_revocation_request is not None:
            from app.access_revocation_requests import complete_with_manual_task

            complete_with_manual_task(
                db,
                task.access_revocation_request,
                task,
                actor,
                evidence_note=evidence_note,
                external_reference=external_reference,
            )
        else:
            revoke_access_grant(db, task.access_grant, actor, sanitize_manual_text(evidence_note))
    elif task.task_type == ManualTaskType.ROTATE_SECRET.value:
        ensure_secret_rotation_completed(task)

    update_task_completion_fields(
        task,
        actor,
        evidence_note=evidence_note,
        external_reference=external_reference,
    )
    audit(
        db,
        actor,
        "manual_task.completed",
        "manual_task",
        task.id,
        f"Completed manual task: {task.title}",
        task_audit_metadata(task),
        category="manual_task",
    )
    publish_manual_task_completed(db, task, actor)
    return task


def reject_task(
    db: Session,
    task: ManualTask,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> ManualTask:
    ensure_can_mutate_task(actor, task)
    ensure_actionable(task)
    ensure_not_terminalizing_linked_revocation_task(task)
    now = utc_now()
    task.status = ManualTaskStatus.REJECTED.value
    task.rejected_at = now
    task.completed_by_id = actor.id
    task.evidence_note = sanitize_manual_text(evidence_note)
    task.external_reference = sanitize_manual_text(
        external_reference,
        max_length=MANUAL_TASK_REFERENCE_LIMIT,
    )
    task.updated_at = now
    audit(
        db,
        actor,
        "manual_task.rejected",
        "manual_task",
        task.id,
        f"Rejected manual task: {task.title}",
        task_audit_metadata(task),
        category="manual_task",
    )
    publish_manual_task_rejected(db, task, actor)
    return task


def escalate_task(
    db: Session,
    task: ManualTask,
    actor: Employee,
    *,
    escalation_reason: str,
    external_reference: str = "",
) -> ManualTask:
    ensure_can_mutate_task(actor, task)
    ensure_actionable(task)
    now = utc_now()
    task.status = ManualTaskStatus.ESCALATED.value
    task.escalated_at = now
    task.completed_by_id = actor.id
    task.escalation_reason = sanitize_manual_text(escalation_reason)
    task.external_reference = sanitize_manual_text(
        external_reference,
        max_length=MANUAL_TASK_REFERENCE_LIMIT,
    )
    task.updated_at = now
    audit(
        db,
        actor,
        "manual_task.escalated",
        "manual_task",
        task.id,
        f"Escalated manual task: {task.title}",
        task_audit_metadata(task),
        category="manual_task",
    )
    publish_manual_task_escalated(db, task, actor)
    return task


def cancel_task(
    db: Session,
    task: ManualTask,
    actor: Employee,
    *,
    evidence_note: str,
    external_reference: str = "",
) -> ManualTask:
    ensure_can_mutate_task(actor, task)
    ensure_actionable(task)
    ensure_not_terminalizing_linked_revocation_task(task)
    now = utc_now()
    task.status = ManualTaskStatus.CANCELED.value
    task.canceled_at = now
    task.completed_by_id = actor.id
    task.evidence_note = sanitize_manual_text(evidence_note)
    task.external_reference = sanitize_manual_text(
        external_reference,
        max_length=MANUAL_TASK_REFERENCE_LIMIT,
    )
    task.updated_at = now
    audit(
        db,
        actor,
        "manual_task.canceled",
        "manual_task",
        task.id,
        f"Canceled manual task: {task.title}",
        task_audit_metadata(task),
        category="manual_task",
    )
    publish_manual_task_canceled(db, task, actor)
    return task


def commit_manual_task_mutation(db: Session) -> None:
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


def dashboard_manual_task_counts(db: Session, user: Employee) -> ManualTaskDashboardCounts:
    now = utc_now()
    visible_tasks = scope_manual_tasks(select(ManualTask.id), user).subquery()
    open_statement = (
        select(func.count())
        .select_from(ManualTask)
        .join(visible_tasks, ManualTask.id == visible_tasks.c.id)
        .where(ManualTask.status.in_(ACTIONABLE_TASK_STATUSES))
    )
    overdue_statement = open_statement.where(
        ManualTask.due_at.is_not(None),
        ManualTask.due_at < now,
    )
    my_statement = open_statement.where(ManualTask.assignee_id == user.id)
    return ManualTaskDashboardCounts(
        open_manual_tasks=db.scalar(open_statement) or 0,
        overdue_manual_tasks=db.scalar(overdue_statement) or 0,
        my_manual_tasks=db.scalar(my_statement) or 0,
    )

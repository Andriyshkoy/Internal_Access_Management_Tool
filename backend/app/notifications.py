from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import (
    AccessGrant,
    AccessRequest,
    AccessReviewCampaign,
    AccessReviewItem,
    AccessRevocationRequest,
    Employee,
    EmployeeStatus,
    LifecyclePlan,
    ManualTask,
    Notification,
    NotificationDelivery,
    ProvisioningJob,
    ProvisioningStatus,
    Service,
    UserRole,
    utcnow,
)
from app.sanitization import sanitize_metadata

STEP_SERVICE_OWNER = "service_owner"
STEP_SECURITY_ADMIN = "security_admin"
STEP_OWNER_OR_SECURITY = "service_owner_or_security_admin"


def active_employees_by_id(db: Session, employee_ids: Iterable[str | None]) -> list[Employee]:
    ordered_ids = [employee_id for employee_id in employee_ids if employee_id]
    if not ordered_ids:
        return []
    unique_ids = list(dict.fromkeys(ordered_ids))
    employees = {
        employee.id: employee
        for employee in db.scalars(
            select(Employee).where(
                Employee.id.in_(unique_ids),
                Employee.status == EmployeeStatus.ACTIVE.value,
            )
        )
    }
    return [employees[employee_id] for employee_id in unique_ids if employee_id in employees]


def active_role_ids(db: Session, roles: set[str]) -> set[str]:
    return set(
        db.scalars(
            select(Employee.id).where(
                Employee.role.in_(roles),
                Employee.status == EmployeeStatus.ACTIVE.value,
            )
        )
    )


def request_context(access_request: AccessRequest) -> dict[str, Any]:
    return {
        "request_id": access_request.id,
        "service_id": access_request.service_id,
        "service_name": access_request.service.name,
        "access_level_id": access_request.access_level_id,
        "access_level_name": access_request.access_level.name,
        "target_employee_id": access_request.employee_id,
        "target_email": access_request.employee.email,
        "requester_id": access_request.requester_id,
        "policy_name": access_request.policy_name,
        "policy_effect": access_request.policy_effect,
        "expires_at": access_request.expires_at,
    }


def grant_context(grant: AccessGrant) -> dict[str, Any]:
    return {
        "grant_id": grant.id,
        "request_id": grant.request_id,
        "service_id": grant.service_id,
        "service_name": grant.service.name,
        "access_level_id": grant.access_level_id,
        "access_level_name": grant.access_level.name,
        "target_employee_id": grant.employee_id,
        "target_email": grant.employee.email,
        "grant_status": grant.status,
        "expires_at": grant.expires_at,
        "expiration_processed_at": grant.expiration_processed_at,
    }


def access_review_context(campaign: AccessReviewCampaign, item: AccessReviewItem | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "campaign_id": campaign.id,
        "campaign_name": campaign.name,
        "campaign_status": campaign.status,
        "due_at": campaign.due_at,
    }
    if item is None:
        return metadata

    snapshot = item.grant_snapshot or {}
    grant = item.grant
    metadata.update(
        {
            "item_id": item.id,
            "grant_id": item.grant_id,
            "reviewer_id": item.reviewer_id,
            "reviewer_type": item.reviewer_type,
            "decision": item.decision,
            "decided_by_id": item.decided_by_id,
            "decided_at": item.decided_at,
            "service_id": grant.service_id,
            "service_name": grant.service.name,
            "access_level_id": grant.access_level_id,
            "access_level_name": grant.access_level.name,
            "target_employee_id": grant.employee_id,
            "target_email": grant.employee.email,
            "grant_status": grant.status,
            "snapshot": snapshot,
        }
    )
    return metadata


def job_context(job: ProvisioningJob) -> dict[str, Any]:
    metadata = request_context(job.access_request)
    metadata.update(
        {
            "job_id": job.id,
            "provisioning_type": job.provisioning_type,
            "job_status": job.status,
        }
    )
    return metadata


def manual_task_context(task: ManualTask) -> dict[str, Any]:
    return {
        "task_id": task.id,
        "task_type": task.task_type,
        "task_status": task.status,
        "priority": task.priority,
        "due_at": task.due_at,
        "assignee_id": task.assignee_id,
        "provisioning_job_id": task.provisioning_job_id,
        "access_request_id": task.access_request_id,
        "access_grant_id": task.access_grant_id,
        "access_review_item_id": task.access_review_item_id,
        "access_revocation_request_id": task.access_revocation_request_id,
        "lifecycle_plan_id": task.lifecycle_plan_id,
        "secret_id": task.secret_id,
    }


def manual_task_recipient_ids(db: Session, task: ManualTask) -> set[str]:
    recipient_ids = {task.assignee_id, *active_role_ids(db, {UserRole.SECURITY_ADMIN.value})}
    suppressed_revocation_target_id = (
        task.access_revocation_request.employee_id
        if task.access_revocation_request is not None
        and task.access_revocation_request.suppress_target_notification
        else None
    )
    access_request = task.access_request or (
        task.provisioning_job.access_request if task.provisioning_job else None
    )
    if access_request is not None:
        recipient_ids.update(
            {
                access_request.service.owner_id,
                access_request.requester_id,
                access_request.employee_id,
            }
        )
    if task.access_grant is not None:
        recipient_ids.update(
            {
                task.access_grant.service.owner_id,
                task.access_grant.employee_id,
            }
        )
    if task.access_review_item is not None:
        recipient_ids.add(task.access_review_item.reviewer_id)
        if task.access_review_item.grant is not None:
            recipient_ids.update(
                {
                    task.access_review_item.grant.service.owner_id,
                    task.access_review_item.grant.employee_id,
                }
            )
    if task.access_revocation_request is not None:
        recipient_ids.update(
            revocation_request_recipient_ids(
                db,
                task.access_revocation_request,
                include_target=not task.access_revocation_request.suppress_target_notification,
            )
        )
    if task.secret is not None:
        recipient_ids.update({task.secret.owner_id, task.secret.service.owner_id})
    if suppressed_revocation_target_id is not None:
        recipient_ids.discard(suppressed_revocation_target_id)
    return {recipient_id for recipient_id in recipient_ids if recipient_id}


def publish_manual_task_event(
    db: Session,
    task: ManualTask,
    actor: Employee | None,
    *,
    event_type: str,
    severity: str,
    title: str,
    body: str,
    dedupe_suffix: str,
) -> None:
    publish_to_recipients(
        db,
        active_employees_by_id(db, manual_task_recipient_ids(db, task)),
        event_type=event_type,
        severity=severity,
        title=title,
        body=body,
        entity_type="manual_task",
        entity_id=task.id,
        target_section="tasks",
        actor=actor,
        action_url=f"/manual-tasks/{task.id}",
        metadata=manual_task_context(task),
        dedupe_key=f"manual_task:{task.id}:{dedupe_suffix}",
    )


def publish_manual_task_assigned(db: Session, task: ManualTask, actor: Employee | None) -> None:
    publish_manual_task_event(
        db,
        task,
        actor,
        event_type="manual_task.assigned",
        severity="warning" if task.priority in {"high", "critical"} else "info",
        title="Manual task assigned",
        body=task.title,
        dedupe_suffix="assigned",
    )


def publish_manual_task_completed(db: Session, task: ManualTask, actor: Employee) -> None:
    publish_manual_task_event(
        db,
        task,
        actor,
        event_type="manual_task.completed",
        severity="success",
        title="Manual task completed",
        body=task.title,
        dedupe_suffix="completed",
    )


def publish_manual_task_rejected(db: Session, task: ManualTask, actor: Employee) -> None:
    publish_manual_task_event(
        db,
        task,
        actor,
        event_type="manual_task.rejected",
        severity="warning",
        title="Manual task rejected",
        body=task.title,
        dedupe_suffix="rejected",
    )


def publish_manual_task_escalated(db: Session, task: ManualTask, actor: Employee) -> None:
    publish_manual_task_event(
        db,
        task,
        actor,
        event_type="manual_task.escalated",
        severity="warning",
        title="Manual task escalated",
        body=task.title,
        dedupe_suffix="escalated",
    )


def publish_manual_task_canceled(db: Session, task: ManualTask, actor: Employee) -> None:
    publish_manual_task_event(
        db,
        task,
        actor,
        event_type="manual_task.canceled",
        severity="info",
        title="Manual task canceled",
        body=task.title,
        dedupe_suffix="canceled",
    )


def publish_notification(
    db: Session,
    recipient: Employee,
    *,
    event_type: str,
    severity: str,
    title: str,
    body: str,
    entity_type: str,
    entity_id: str,
    target_section: str,
    actor: Employee | None = None,
    action_url: str | None = None,
    metadata: dict[str, Any] | None = None,
    dedupe_key: str | None = None,
) -> Notification | None:
    if recipient.status != EmployeeStatus.ACTIVE.value:
        return None

    recipient_dedupe_key = f"{dedupe_key}:recipient:{recipient.id}" if dedupe_key else None
    if recipient_dedupe_key is not None:
        with db.no_autoflush:
            existing = db.scalar(
                select(Notification).where(Notification.dedupe_key == recipient_dedupe_key)
            )
        if existing is not None:
            return existing

    notification = Notification(
        recipient_id=recipient.id,
        actor_id=actor.id if actor else None,
        event_type=event_type,
        severity=severity,
        title=title[:200],
        body=body,
        entity_type=entity_type,
        entity_id=entity_id,
        target_section=target_section,
        action_url=action_url,
        metadata_json=sanitize_metadata(metadata or {}),
        dedupe_key=recipient_dedupe_key,
    )
    db.add(notification)
    db.flush([notification])

    for channel, recipient_address in (
        ("in_app", recipient.id),
        ("email_mock", recipient.email),
        ("slack_mock", f"mock-slack:{recipient.email}"),
    ):
        db.add(
            NotificationDelivery(
                notification_id=notification.id,
                channel=channel,
                recipient_address=recipient_address,
                status="sent",
                payload=delivery_payload(notification),
                provider_message_id=f"{channel}:{notification.id}",
                attempts=1,
                sent_at=utcnow(),
            )
        )
    return notification


def delivery_payload(notification: Notification) -> dict[str, Any]:
    return {
        "notification_id": notification.id,
        "event_type": notification.event_type,
        "severity": notification.severity,
        "title": notification.title,
        "body": notification.body,
        "entity_type": notification.entity_type,
        "entity_id": notification.entity_id,
        "target_section": notification.target_section,
        "action_url": notification.action_url,
        "metadata": sanitize_metadata(notification.metadata_json or {}),
    }


def publish_to_recipients(
    db: Session,
    recipients: Iterable[Employee],
    *,
    event_type: str,
    severity: str,
    title: str,
    body: str,
    entity_type: str,
    entity_id: str,
    target_section: str,
    actor: Employee | None = None,
    action_url: str | None = None,
    metadata: dict[str, Any] | None = None,
    dedupe_key: str | None = None,
) -> None:
    for recipient in recipients:
        publish_notification(
            db,
            recipient,
            event_type=event_type,
            severity=severity,
            title=title,
            body=body,
            entity_type=entity_type,
            entity_id=entity_id,
            target_section=target_section,
            actor=actor,
            action_url=action_url,
            metadata=metadata,
            dedupe_key=dedupe_key,
        )


def requester_and_target(db: Session, access_request: AccessRequest) -> list[Employee]:
    return active_employees_by_id(db, [access_request.requester_id, access_request.employee_id])


def active_service_owner_ids(db: Session, service: Service) -> set[str]:
    if not service.owner_id:
        return set()
    owner = db.get(Employee, service.owner_id)
    if owner is None or owner.status != EmployeeStatus.ACTIVE.value:
        return set()
    return {owner.id}


def eligible_next_approver_ids(db: Session, access_request: AccessRequest) -> set[str]:
    summary = access_request.approval_decision_summary or {}
    step = summary.get("next_step") if isinstance(summary, dict) else None
    if not isinstance(step, dict):
        return set()

    kind = step.get("kind")
    security_admin_ids = active_role_ids(db, {UserRole.SECURITY_ADMIN.value})
    if kind == STEP_SERVICE_OWNER:
        candidate_ids = active_service_owner_ids(db, access_request.service)
    elif kind == STEP_SECURITY_ADMIN:
        candidate_ids = set(security_admin_ids)
    elif kind == STEP_OWNER_OR_SECURITY:
        candidate_ids = active_service_owner_ids(db, access_request.service) | security_admin_ids
    else:
        candidate_ids = set()

    blocked_ids = {access_request.requester_id, access_request.employee_id}
    distinct_step_keys = set(step.get("distinct_from") or [])
    for decision in access_request.approval_decisions:
        if decision.step_key in distinct_step_keys and decision.actor_id:
            blocked_ids.add(decision.actor_id)
    return candidate_ids - blocked_ids


def provisioning_actor_ids(db: Session, job: ProvisioningJob) -> set[str]:
    access_request = job.access_request
    actor_ids = active_service_owner_ids(db, access_request.service) | active_role_ids(
        db,
        {UserRole.SECURITY_ADMIN.value},
    )
    return actor_ids - {access_request.requester_id, access_request.employee_id}


def publish_request_requires_approval(
    db: Session,
    access_request: AccessRequest,
    actor: Employee,
) -> None:
    metadata = request_context(access_request)
    service_name = access_request.service.name
    level_name = access_request.access_level.name
    target_email = access_request.employee.email

    publish_to_recipients(
        db,
        requester_and_target(db, access_request),
        event_type="access_request.created_requires_approval",
        severity="info",
        title="Access request submitted",
        body=f"{service_name} {level_name} for {target_email} is waiting for approval.",
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=metadata,
        dedupe_key=f"access_request:{access_request.id}:created_requires_approval",
    )

    approvers = active_employees_by_id(db, eligible_next_approver_ids(db, access_request))
    publish_to_recipients(
        db,
        approvers,
        event_type="access_request.approval_required",
        severity="warning",
        title="Approval required",
        body=f"{target_email} needs {level_name} in {service_name}.",
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=metadata,
        dedupe_key=f"access_request:{access_request.id}:approval_required:initial",
    )


def publish_request_auto_approved(db: Session, access_request: AccessRequest) -> None:
    service_name = access_request.service.name
    level_name = access_request.access_level.name
    publish_to_recipients(
        db,
        requester_and_target(db, access_request),
        event_type="access_request.auto_approved",
        severity="success",
        title="Access request auto-approved",
        body=f"{service_name} {level_name} was approved by policy.",
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        action_url=f"/access-requests/{access_request.id}",
        metadata=request_context(access_request),
        dedupe_key=f"access_request:{access_request.id}:auto_approved",
    )


def publish_approval_step_advanced(
    db: Session,
    access_request: AccessRequest,
    actor: Employee,
) -> None:
    metadata = request_context(access_request)
    next_step = (access_request.approval_decision_summary or {}).get("next_step") or {}
    metadata["next_step_kind"] = next_step.get("kind")
    metadata["next_step_label"] = next_step.get("label")
    publish_to_recipients(
        db,
        active_employees_by_id(db, eligible_next_approver_ids(db, access_request)),
        event_type="access_request.approval_step_advanced",
        severity="warning",
        title="Next approval step required",
        body=(
            f"{access_request.employee.email} needs {access_request.access_level.name} "
            f"in {access_request.service.name}."
        ),
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=metadata,
        dedupe_key=(
            f"access_request:{access_request.id}:approval_step_advanced:"
            f"{metadata.get('next_step_kind')}"
        ),
    )


def publish_request_final_approved(
    db: Session,
    access_request: AccessRequest,
    actor: Employee,
) -> None:
    publish_to_recipients(
        db,
        requester_and_target(db, access_request),
        event_type="access_request.final_approved",
        severity="success",
        title="Access request approved",
        body=(
            f"{access_request.service.name} {access_request.access_level.name} "
            f"for {access_request.employee.email} is ready for provisioning."
        ),
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=request_context(access_request),
        dedupe_key=f"access_request:{access_request.id}:final_approved",
    )


def publish_request_rejected(
    db: Session,
    access_request: AccessRequest,
    actor: Employee | None,
) -> None:
    publish_to_recipients(
        db,
        requester_and_target(db, access_request),
        event_type="access_request.rejected",
        severity="warning",
        title="Access request rejected",
        body=(
            f"{access_request.service.name} {access_request.access_level.name} "
            f"for {access_request.employee.email} was rejected."
        ),
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=request_context(access_request),
        dedupe_key=f"access_request:{access_request.id}:rejected",
    )


def grant_recipient_ids(db: Session, grant: AccessGrant) -> set[str]:
    return {
        grant.employee_id,
        grant.service.owner_id,
        *active_role_ids(db, {UserRole.SECURITY_ADMIN.value}),
    }


def publish_access_grant_pending_revocation(
    db: Session,
    grant: AccessGrant,
    actor: Employee,
) -> None:
    publish_to_recipients(
        db,
        active_employees_by_id(db, grant_recipient_ids(db, grant)),
        event_type="access_grant.expiration_pending_revocation",
        severity="warning",
        title="Temporary access expired",
        body=(
            f"{grant.service.name} {grant.access_level.name} for "
            f"{grant.employee.email} is pending revocation."
        ),
        entity_type="access_grant",
        entity_id=grant.id,
        target_section="grants",
        actor=actor,
        action_url=f"/access-grants/{grant.id}",
        metadata=grant_context(grant),
        dedupe_key=f"access_grant:{grant.id}:expiration_pending_revocation",
    )


def publish_access_grant_revoked(
    db: Session,
    grant: AccessGrant,
    actor: Employee,
    previous_status: str,
    removed_secret_grants: int,
    *,
    metadata: dict[str, Any] | None = None,
    suppress_target_notification: bool = False,
) -> None:
    event_metadata = metadata or grant_context(grant)
    event_metadata["previous_status"] = previous_status
    event_metadata["removed_secret_grants"] = removed_secret_grants
    recipient_ids = grant_recipient_ids(db, grant)
    if suppress_target_notification:
        recipient_ids.discard(grant.employee_id)
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="access_grant.revoked",
        severity="warning",
        title="Access revoked",
        body=f"{grant.service.name} {grant.access_level.name} for {grant.employee.email} was revoked.",
        entity_type="access_grant",
        entity_id=grant.id,
        target_section="grants",
        actor=actor,
        action_url=f"/access-grants/{grant.id}",
        metadata=event_metadata,
        dedupe_key=f"access_grant:{grant.id}:revoked",
    )


def revocation_request_context(request: AccessRevocationRequest) -> dict[str, Any]:
    return {
        "revocation_request_id": request.id,
        "grant_id": request.access_grant_id,
        "requester_id": request.requester_id,
        "target_employee_id": request.employee_id,
        "target_email": request.employee.email,
        "service_id": request.service_id,
        "service_name": request.service.name,
        "access_level_id": request.access_level_id,
        "access_level_name": request.access_level.name,
        "status": request.status,
        "source": request.source,
        "reason_code": request.reason_code,
        "priority": request.priority,
        "suppress_target_notification": request.suppress_target_notification,
        "access_review_item_id": request.access_review_item_id,
        "evidence_note": request.evidence_note,
        "external_reference": request.external_reference,
    }


def revocation_request_recipient_ids(
    db: Session,
    request: AccessRevocationRequest,
    *,
    include_target: bool,
) -> set[str]:
    recipient_ids = {
        request.requester_id,
        request.service.owner_id,
        *active_role_ids(db, {UserRole.SECURITY_ADMIN.value}),
    }
    if include_target:
        recipient_ids.add(request.employee_id)
    else:
        recipient_ids.discard(request.employee_id)
    return {recipient_id for recipient_id in recipient_ids if recipient_id}


def publish_access_revocation_request_event(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
    *,
    suffix: str,
    severity: str,
    title: str,
    body: str,
    approval_only: bool = False,
    include_target: bool | None = None,
) -> None:
    metadata = revocation_request_context(request)
    target_allowed = (
        not request.suppress_target_notification
        if include_target is None
        else include_target and not request.suppress_target_notification
    )
    recipient_ids = revocation_request_recipient_ids(db, request, include_target=target_allowed)
    if approval_only:
        recipient_ids = (
            active_service_owner_ids(db, request.service)
            | active_role_ids(db, {UserRole.SECURITY_ADMIN.value})
        ) - {request.requester_id, request.employee_id}
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type=f"access_revocation_request.{suffix}",
        severity=severity,
        title=title,
        body=body,
        entity_type="access_revocation_request",
        entity_id=request.id,
        target_section="revocations",
        actor=actor,
        action_url=f"/access-revocation-requests/{request.id}",
        metadata=metadata,
        dedupe_key=f"access_revocation_request:{request.id}:{suffix}",
    )


def publish_access_revocation_request_created(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="created",
        severity="warning" if request.priority in {"high", "critical"} else "info",
        title="Access revocation requested",
        body=f"{request.service.name} {request.access_level.name} for {request.employee.email}.",
    )


def publish_access_revocation_request_approval_required(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="approval_required",
        severity="warning",
        title="Revocation approval required",
        body=f"Approve revocation for {request.employee.email} in {request.service.name}.",
        approval_only=True,
        include_target=False,
    )


def publish_access_revocation_request_approved(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="approved",
        severity="warning",
        title="Access revocation approved",
        body=f"{request.service.name} access for {request.employee.email} is pending action.",
    )


def publish_access_revocation_request_pending_action(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee | None,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="pending_action",
        severity="warning",
        title="Access revocation pending action",
        body=f"Complete revocation for {request.employee.email} in {request.service.name}.",
    )


def publish_access_revocation_request_rejected(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="rejected",
        severity="info",
        title="Access revocation rejected",
        body=f"{request.service.name} access revocation for {request.employee.email} was rejected.",
    )


def publish_access_revocation_request_canceled(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="canceled",
        severity="info",
        title="Access revocation canceled",
        body=f"{request.service.name} access revocation for {request.employee.email} was canceled.",
    )


def publish_access_revocation_request_completed(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="completed",
        severity="success",
        title="Access revocation completed",
        body=f"{request.service.name} access for {request.employee.email} was revoked.",
    )


def publish_access_revocation_request_failed(
    db: Session,
    request: AccessRevocationRequest,
    actor: Employee,
) -> None:
    publish_access_revocation_request_event(
        db,
        request,
        actor,
        suffix="failed",
        severity="warning",
        title="Access revocation failed",
        body=f"{request.service.name} access revocation for {request.employee.email} failed.",
    )


def publish_access_review_assigned(
    db: Session,
    campaign: AccessReviewCampaign,
    item: AccessReviewItem,
    actor: Employee,
) -> None:
    publish_to_recipients(
        db,
        active_employees_by_id(db, [item.reviewer_id]),
        event_type="access_review.assigned",
        severity="warning",
        title="Access review assigned",
        body=(
            f"Review {item.grant.service.name} {item.grant.access_level.name} "
            f"for {item.grant.employee.email}."
        ),
        entity_type="access_review_item",
        entity_id=item.id,
        target_section="reviews",
        actor=actor,
        action_url=f"/access-review-campaigns/{campaign.id}",
        metadata=access_review_context(campaign, item),
        dedupe_key=f"access_review_item:{item.id}:assigned",
    )


def publish_access_review_item_decided(
    db: Session,
    campaign: AccessReviewCampaign,
    item: AccessReviewItem,
    actor: Employee,
    *,
    is_override: bool,
) -> None:
    metadata = access_review_context(campaign, item)
    metadata["override"] = is_override
    recipient_ids = {
        item.reviewer_id,
        item.grant.employee_id,
        *active_role_ids(db, {UserRole.SECURITY_ADMIN.value}),
    }
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="access_review.item_decided",
        severity="info" if item.decision != "needs_investigation" else "warning",
        title="Access review item decided",
        body=(
            f"{item.reviewer_type} review for {item.grant.employee.email} "
            f"was decided as {item.decision}."
        ),
        entity_type="access_review_item",
        entity_id=item.id,
        target_section="reviews",
        actor=actor,
        action_url=f"/access-review-campaigns/{campaign.id}",
        metadata=metadata,
        dedupe_key=f"access_review_item:{item.id}:decided",
    )


def publish_access_review_revoke_requested(
    db: Session,
    campaign: AccessReviewCampaign,
    item: AccessReviewItem,
    actor: Employee,
) -> None:
    publish_to_recipients(
        db,
        active_employees_by_id(db, grant_recipient_ids(db, item.grant)),
        event_type="access_review.revoke_requested",
        severity="warning",
        title="Access review requested revocation",
        body=(
            f"{item.grant.service.name} {item.grant.access_level.name} for "
            f"{item.grant.employee.email} is pending revocation."
        ),
        entity_type="access_grant",
        entity_id=item.grant_id,
        target_section="reviews",
        actor=actor,
        action_url=f"/access-review-campaigns/{campaign.id}",
        metadata=access_review_context(campaign, item),
        dedupe_key=f"access_review_item:{item.id}:revoke_requested",
    )


def publish_access_request_expired(
    db: Session,
    access_request: AccessRequest,
    actor: Employee,
) -> None:
    recipient_ids = {
        access_request.requester_id,
        access_request.employee_id,
        access_request.service.owner_id,
        *active_role_ids(db, {UserRole.SECURITY_ADMIN.value}),
    }
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="access_request.expired",
        severity="warning",
        title="Access request expired",
        body=(
            f"{access_request.service.name} {access_request.access_level.name} "
            f"for {access_request.employee.email} expired before provisioning."
        ),
        entity_type="access_request",
        entity_id=access_request.id,
        target_section="requests",
        actor=actor,
        action_url=f"/access-requests/{access_request.id}",
        metadata=request_context(access_request),
        dedupe_key=f"access_request:{access_request.id}:expired",
    )


def publish_provisioning_job_created(
    db: Session,
    job: ProvisioningJob,
    actor: Employee | None,
) -> None:
    publish_to_recipients(
        db,
        active_employees_by_id(db, provisioning_actor_ids(db, job)),
        event_type="provisioning.job_created",
        severity="info",
        title="Provisioning job created",
        body=(
            f"{job.access_request.service.name} {job.access_request.access_level.name} "
            f"for {job.access_request.employee.email} is ready."
        ),
        entity_type="provisioning_job",
        entity_id=job.id,
        target_section="provisioning",
        actor=actor,
        action_url=f"/provisioning-jobs/{job.id}",
        metadata=job_context(job),
        dedupe_key=f"provisioning_job:{job.id}:created",
    )


def publish_provisioning_waiting(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
) -> None:
    if job.status == ProvisioningStatus.WAITING_INVITE.value:
        event_type = "provisioning.waiting_invite"
        title = "Invite provisioning is waiting"
        target_recipients = active_employees_by_id(db, [job.access_request.employee_id])
        follow_up_recipients = active_employees_by_id(db, provisioning_actor_ids(db, job))
        publish_to_recipients(
            db,
            target_recipients,
            event_type=event_type,
            severity="info",
            title=title,
            body=f"{job.access_request.service.name} invite is waiting for completion.",
            entity_type="provisioning_job",
            entity_id=job.id,
            target_section="provisioning",
            actor=actor,
            action_url=f"/provisioning-jobs/{job.id}",
            metadata=job_context(job),
            dedupe_key=f"provisioning_job:{job.id}:waiting_invite:target",
        )
        publish_to_recipients(
            db,
            follow_up_recipients,
            event_type=event_type,
            severity="warning",
            title=title,
            body=f"Follow up on {job.access_request.service.name} invite provisioning.",
            entity_type="provisioning_job",
            entity_id=job.id,
            target_section="provisioning",
            actor=actor,
            action_url=f"/provisioning-jobs/{job.id}",
            metadata=job_context(job),
            dedupe_key=f"provisioning_job:{job.id}:waiting_invite:follow_up",
        )
        return

    publish_to_recipients(
        db,
        active_employees_by_id(db, provisioning_actor_ids(db, job)),
        event_type="provisioning.waiting_manual",
        severity="warning",
        title="Manual provisioning required",
        body=f"Complete manual provisioning for {job.access_request.employee.email}.",
        entity_type="provisioning_job",
        entity_id=job.id,
        target_section="provisioning",
        actor=actor,
        action_url=f"/provisioning-jobs/{job.id}",
        metadata=job_context(job),
        dedupe_key=f"provisioning_job:{job.id}:waiting_manual",
    )


def publish_provisioning_completed(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
) -> None:
    recipient_ids = [
        job.access_request.requester_id,
        job.access_request.employee_id,
        job.access_request.service.owner_id,
    ]
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="provisioning.completed",
        severity="success",
        title="Provisioning completed",
        body=(
            f"{job.access_request.service.name} {job.access_request.access_level.name} "
            f"was completed for {job.access_request.employee.email}."
        ),
        entity_type="provisioning_job",
        entity_id=job.id,
        target_section="provisioning",
        actor=actor,
        action_url=f"/provisioning-jobs/{job.id}",
        metadata=job_context(job),
        dedupe_key=f"provisioning_job:{job.id}:completed",
    )


def publish_provisioning_canceled_offboarding(
    db: Session,
    job: ProvisioningJob,
    actor: Employee,
) -> None:
    recipient_ids = [job.access_request.requester_id, *provisioning_actor_ids(db, job)]
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="provisioning.canceled_offboarding",
        severity="warning",
        title="Provisioning canceled by offboarding",
        body=(
            f"{job.access_request.service.name} provisioning for "
            f"{job.access_request.employee.email} was canceled."
        ),
        entity_type="provisioning_job",
        entity_id=job.id,
        target_section="provisioning",
        actor=actor,
        action_url=f"/provisioning-jobs/{job.id}",
        metadata=job_context(job),
        dedupe_key=f"provisioning_job:{job.id}:canceled_offboarding",
    )


def affected_owner_ids(
    grants: Iterable[AccessGrant] = (),
    requests: Iterable[AccessRequest] = (),
    jobs: Iterable[ProvisioningJob] = (),
) -> set[str]:
    owner_ids: set[str] = set()
    for grant in grants:
        if grant.service.owner_id:
            owner_ids.add(grant.service.owner_id)
    for access_request in requests:
        if access_request.service.owner_id:
            owner_ids.add(access_request.service.owner_id)
    for job in jobs:
        if job.access_request.service.owner_id:
            owner_ids.add(job.access_request.service.owner_id)
    return owner_ids


def publish_offboarding_started(
    db: Session,
    plan: LifecyclePlan,
    actor: Employee,
    *,
    grants: Iterable[AccessGrant] = (),
    requests: Iterable[AccessRequest] = (),
    jobs: Iterable[ProvisioningJob] = (),
) -> None:
    grant_list = list(grants)
    request_list = list(requests)
    job_list = list(jobs)
    recipient_ids = {
        actor.id,
        *active_role_ids(db, {UserRole.HR.value, UserRole.SECURITY_ADMIN.value}),
        *affected_owner_ids(grant_list, request_list, job_list),
    }
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="lifecycle.offboarding_started",
        severity="warning",
        title="Offboarding started",
        body=f"Offboarding started for {plan.employee.email}.",
        entity_type="lifecycle_plan",
        entity_id=plan.id,
        target_section="lifecycle",
        actor=actor,
        action_url=f"/lifecycle/plans/{plan.id}",
        metadata={
            "plan_id": plan.id,
            "employee_id": plan.employee_id,
            "employee_email": plan.employee.email,
            "plan_type": plan.plan_type,
            "canceled_jobs": len(job_list),
            "rejected_requests": len(request_list),
            "revoked_grants": len(grant_list),
        },
        dedupe_key=f"lifecycle_plan:{plan.id}:offboarding_started",
    )


def lifecycle_plan_owner_ids(db: Session, plan: LifecyclePlan) -> set[str]:
    owner_ids: set[str] = set()
    for item in plan.checklist or []:
        if not isinstance(item, dict):
            continue
        grant_id = item.get("grant_id")
        request_id = item.get("request_id")
        job_id = item.get("job_id")
        if isinstance(grant_id, str):
            grant = db.get(AccessGrant, grant_id)
            if grant is not None and grant.service.owner_id:
                owner_ids.add(grant.service.owner_id)
        if isinstance(request_id, str):
            access_request = db.get(AccessRequest, request_id)
            if access_request is not None and access_request.service.owner_id:
                owner_ids.add(access_request.service.owner_id)
        if isinstance(job_id, str):
            job = db.get(ProvisioningJob, job_id)
            if job is not None and job.access_request.service.owner_id:
                owner_ids.add(job.access_request.service.owner_id)
    return owner_ids


def publish_offboarding_completed(db: Session, plan: LifecyclePlan, actor: Employee) -> None:
    recipient_ids = {
        actor.id,
        plan.created_by_id,
        *active_role_ids(db, {UserRole.HR.value, UserRole.SECURITY_ADMIN.value}),
        *lifecycle_plan_owner_ids(db, plan),
    }
    publish_to_recipients(
        db,
        active_employees_by_id(db, recipient_ids),
        event_type="lifecycle.offboarding_completed",
        severity="success",
        title="Offboarding completed",
        body=f"Offboarding plan for {plan.employee.email} was completed.",
        entity_type="lifecycle_plan",
        entity_id=plan.id,
        target_section="lifecycle",
        actor=actor,
        action_url=f"/lifecycle/plans/{plan.id}",
        metadata={
            "plan_id": plan.id,
            "employee_id": plan.employee_id,
            "employee_email": plan.employee.email,
            "plan_type": plan.plan_type,
        },
        dedupe_key=f"lifecycle_plan:{plan.id}:offboarding_completed",
    )

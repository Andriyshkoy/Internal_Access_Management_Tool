from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app import access_revocation_requests
from app.approval_policies import create_access_request_with_policy
from app.audit import audit
from app.db import get_db
from app.models import (
    AccessGrant,
    AccessLevel,
    AccessRequest,
    Employee,
    EmployeeStatus,
    GrantStatus,
    LifecyclePlan,
    LifecycleStatus,
    LifecycleTemplate,
    LifecycleType,
    RequestStatus,
    SecretAccessGrant,
)
from app.notifications import (
    publish_offboarding_completed,
    publish_offboarding_started,
    publish_request_rejected,
)
from app.policies import ensure_lifecycle_operator
from app.provisioning import cancel_open_jobs_for_employee
from app.schemas import LifecyclePlanCreate, LifecyclePlanOut
from app.security import get_current_user

router = APIRouter(prefix="/lifecycle", tags=["lifecycle"])


def plan_options():
    return (
        joinedload(LifecyclePlan.employee).joinedload(Employee.department),
        joinedload(LifecyclePlan.created_by).joinedload(Employee.department),
    )


@router.get("/plans", response_model=list[LifecyclePlanOut])
def list_plans(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[LifecyclePlan]:
    ensure_lifecycle_operator(current_user)
    result = db.execute(
        select(LifecyclePlan).options(*plan_options()).order_by(LifecyclePlan.created_at.desc())
    )
    return list(result.unique().scalars())


@router.post("/onboarding", response_model=LifecyclePlanOut)
def create_onboarding_plan(
    payload: LifecyclePlanCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> LifecyclePlan:
    ensure_lifecycle_operator(current_user)
    employee = db.get(Employee, payload.employee_id)
    if employee is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Employee not found")
    template = db.scalar(
        select(LifecycleTemplate).where(
            LifecycleTemplate.department_name == (employee.department.name if employee.department else "")
        )
    )
    checklist = template.checklist if template else [{"label": "Manual access review", "status": "open"}]
    plan = LifecyclePlan(
        plan_type=LifecycleType.ONBOARDING.value,
        employee_id=employee.id,
        created_by_id=current_user.id,
        checklist=checklist,
    )
    db.add(plan)
    db.flush()
    if template:
        for level_id in template.access_level_ids:
            level = db.get(AccessLevel, level_id)
            if level:
                create_access_request_with_policy(
                    db,
                    current_user,
                    employee,
                    level.service,
                    level,
                    f"Onboarding template: {template.name}",
                )
    audit(db, current_user, "lifecycle.onboarding_started", "employee", employee.id, f"Started onboarding for {employee.email}")
    db.commit()
    return get_plan_or_404(db, plan.id)


@router.post("/offboarding", response_model=LifecyclePlanOut)
def create_offboarding_plan(
    payload: LifecyclePlanCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> LifecyclePlan:
    ensure_lifecycle_operator(current_user)
    employee = db.get(Employee, payload.employee_id)
    if employee is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Employee not found")
    employee.status = EmployeeStatus.OFFBOARDING.value
    active_grants = list(
        db.scalars(
            select(AccessGrant).where(
                AccessGrant.employee_id == employee.id,
                AccessGrant.status.in_(
                    (
                        GrantStatus.ACTIVE.value,
                        GrantStatus.PENDING_REVOCATION.value,
                    )
                ),
            )
        )
    )
    secret_grants = list(
        db.scalars(
            select(SecretAccessGrant)
            .where(SecretAccessGrant.employee_id == employee.id)
            .options(joinedload(SecretAccessGrant.secret))
        )
    )
    open_requests = list(
        db.scalars(
            select(AccessRequest)
            .where(
                AccessRequest.employee_id == employee.id,
                AccessRequest.status.in_(
                    (
                        RequestStatus.PENDING.value,
                        RequestStatus.APPROVED.value,
                    )
                ),
            )
            .options(joinedload(AccessRequest.service), joinedload(AccessRequest.access_level))
        )
    )
    canceled_jobs = cancel_open_jobs_for_employee(db, employee, current_user)
    checklist = []
    now = datetime.now(timezone.utc)
    for job in canceled_jobs:
        checklist.append(
            {
                "label": f"Cancel provisioning job for {job.access_request.service.name}: {job.access_request.access_level.name}",
                "status": "completed",
                "job_id": job.id,
                "previous_status": (job.run_log[-1].get("previous_status") if job.run_log else None),
            }
        )
    for access_request in open_requests:
        previous_status = access_request.status
        access_request.status = RequestStatus.REJECTED.value
        access_request.decision_note = f"Automatically rejected during offboarding for {employee.email}."
        access_request.decided_by_id = current_user.id
        access_request.decided_at = now
        checklist.append(
            {
                "label": f"Reject {access_request.service.name}: {access_request.access_level.name} request",
                "status": "completed",
                "request_id": access_request.id,
                "previous_status": previous_status,
            }
        )
        audit(
            db,
            current_user,
            "access_request.rejected",
            "access_request",
            access_request.id,
            f"Rejected {previous_status} request for {employee.email} during offboarding",
            {"previous_status": previous_status},
        )
        publish_request_rejected(db, access_request, current_user)
    for grant in active_grants:
        previous_status = grant.status
        reason = f"Automatically revoked during offboarding for {employee.email}."
        grant.status = GrantStatus.REVOKED.value
        grant.revoked_at = now
        grant.revoked_by_id = current_user.id
        grant.revocation_reason = reason
        checklist.append(
            {
                "label": f"Revoke {grant.service.name}: {grant.access_level.name}",
                "status": "completed",
                "grant_id": grant.id,
            }
        )
        audit(
            db,
            current_user,
            "access_grant.revoked",
            "access_grant",
            grant.id,
            f"Revoked {grant.service.name} access for {employee.email} during offboarding",
            {
                "previous_status": previous_status,
                "service_id": grant.service_id,
                "access_level_id": grant.access_level_id,
                "request_id": grant.request_id,
                "reason": reason,
                "source": "offboarding",
            },
        )
        completed_revocation_requests = (
            access_revocation_requests.complete_open_requests_for_grant_after_offboarding(
                db,
                grant,
                current_user,
                reason=reason,
            )
        )
        if completed_revocation_requests:
            checklist.append(
                {
                    "label": f"Complete open revocation requests for {grant.service.name}: {grant.access_level.name}",
                    "status": "completed",
                    "grant_id": grant.id,
                    "revocation_requests": completed_revocation_requests,
                }
            )
    for grant in secret_grants:
        checklist.append(
            {
                "label": f"Revoke vault access: {grant.secret.name}",
                "status": "completed",
                "secret_id": grant.secret_id,
            }
        )
        audit(
            db,
            current_user,
            "vault.secret_access_revoked",
            "secret",
            grant.secret_id,
            f"Revoked vault access for {employee.email} during offboarding",
        )
        db.delete(grant)
    if not checklist:
        checklist.append({"label": "No active grants found", "status": "completed"})
    plan = LifecyclePlan(
        plan_type=LifecycleType.OFFBOARDING.value,
        employee_id=employee.id,
        created_by_id=current_user.id,
        checklist=checklist,
    )
    db.add(plan)
    db.flush()
    publish_offboarding_started(
        db,
        plan,
        current_user,
        grants=active_grants,
        requests=open_requests,
        jobs=canceled_jobs,
    )
    audit(
        db,
        current_user,
        "lifecycle.offboarding_started",
        "employee",
        employee.id,
        (
            f"Started offboarding for {employee.email}; revoked {len(active_grants)} grants, "
            f"{len(secret_grants)} vault grants, rejected {len(open_requests)} access requests, "
            f"and canceled {len(canceled_jobs)} provisioning jobs"
        ),
    )
    db.commit()
    return get_plan_or_404(db, plan.id)


def get_plan_or_404(db: Session, plan_id: str) -> LifecyclePlan:
    plan = db.scalar(select(LifecyclePlan).where(LifecyclePlan.id == plan_id).options(*plan_options()))
    if plan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lifecycle plan not found")
    return plan


@router.post("/plans/{plan_id}/complete", response_model=LifecyclePlanOut)
def complete_plan(
    plan_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> LifecyclePlan:
    ensure_lifecycle_operator(current_user)
    plan = get_plan_or_404(db, plan_id)
    plan.status = LifecycleStatus.COMPLETED.value
    plan.completed_at = datetime.now(timezone.utc)
    if plan.plan_type == LifecycleType.OFFBOARDING.value:
        plan.employee.status = EmployeeStatus.TERMINATED.value
        publish_offboarding_completed(db, plan, current_user)
    audit(db, current_user, "lifecycle.completed", "lifecycle_plan", plan.id, f"Completed {plan.plan_type}")
    db.commit()
    return get_plan_or_404(db, plan.id)

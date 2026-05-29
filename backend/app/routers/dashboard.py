from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.access_grants import scope_access_grants
from app.access_reviews import dashboard_review_counts
from app.access_revocation_requests import dashboard_revocation_request_counts
from app.db import get_db
from app.manual_tasks import dashboard_manual_task_counts
from app.models import (
    AccessGrant,
    AccessRequest,
    Employee,
    EmployeeStatus,
    GrantStatus,
    LifecyclePlan,
    LifecycleStatus,
    RequestStatus,
    SecretRecord,
    Service,
    ServiceCriticality,
)
from app.routers.vault import scope_secret_records
from app.schemas import DashboardOut
from app.security import get_current_user

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("", response_model=DashboardOut)
def get_dashboard(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> DashboardOut:
    active_employees = db.scalar(
        select(func.count()).select_from(Employee).where(Employee.status == EmployeeStatus.ACTIVE.value)
    )
    active_grants = db.scalar(
        select(func.count()).select_from(AccessGrant).where(AccessGrant.status == GrantStatus.ACTIVE.value)
    )
    pending_requests = db.scalar(
        select(func.count()).select_from(AccessRequest).where(AccessRequest.status == RequestStatus.PENDING.value)
    )
    now = datetime.now(timezone.utc)
    overdue_secret_rotations = db.scalar(
        scope_secret_records(select(func.count()).select_from(SecretRecord), current_user)
        .where(
            or_(
                SecretRecord.rotation_required_at.is_not(None),
                SecretRecord.rotation_due_at < now,
            )
        )
    )
    critical_services = db.scalar(
        select(func.count()).select_from(Service).where(Service.criticality == ServiceCriticality.CRITICAL.value)
    )
    open_offboarding_plans = db.scalar(
        select(func.count())
        .select_from(LifecyclePlan)
        .where(
            LifecyclePlan.plan_type == "offboarding",
            LifecyclePlan.status == LifecycleStatus.OPEN.value,
        )
    )
    expiring_grants = db.scalar(
        select(func.count())
        .select_from(AccessGrant)
        .where(
            AccessGrant.status == GrantStatus.ACTIVE.value,
            AccessGrant.expires_at.is_not(None),
            AccessGrant.expires_at > now,
            AccessGrant.expires_at <= now + timedelta(days=7),
        )
    )
    expired_active_grants = db.scalar(
        select(func.count())
        .select_from(AccessGrant)
        .where(
            AccessGrant.status == GrantStatus.ACTIVE.value,
            AccessGrant.expires_at.is_not(None),
            AccessGrant.expires_at <= now,
        )
    )
    pending_revocations = db.scalar(
        scope_access_grants(select(func.count()).select_from(AccessGrant), current_user).where(
            AccessGrant.status == GrantStatus.PENDING_REVOCATION.value
        )
    )
    review_counts = dashboard_review_counts(db, current_user)
    manual_task_counts = dashboard_manual_task_counts(db, current_user)
    revocation_counts = dashboard_revocation_request_counts(db, current_user)

    risk_items = []
    if pending_requests:
        risk_items.append({"level": "medium", "title": "Pending access approvals", "count": pending_requests})
    if expiring_grants:
        risk_items.append({"level": "medium", "title": "Temporary access expiring soon", "count": expiring_grants})
    if expired_active_grants:
        risk_items.append({"level": "high", "title": "Expired active access grants", "count": expired_active_grants})
    if pending_revocations:
        risk_items.append({"level": "high", "title": "Access pending revocation", "count": pending_revocations})
    if revocation_counts.revocation_requests_pending_action:
        risk_items.append(
            {
                "level": "high",
                "title": "Revocation requests pending action",
                "count": revocation_counts.revocation_requests_pending_action,
            }
        )
    if revocation_counts.revocation_requests_pending_approval:
        risk_items.append(
            {
                "level": "medium",
                "title": "Revocation requests pending approval",
                "count": revocation_counts.revocation_requests_pending_approval,
            }
        )
    if manual_task_counts.overdue_manual_tasks:
        risk_items.append(
            {
                "level": "high",
                "title": "Overdue manual tasks",
                "count": manual_task_counts.overdue_manual_tasks,
            }
        )
    elif manual_task_counts.open_manual_tasks:
        risk_items.append(
            {
                "level": "medium",
                "title": "Open manual tasks",
                "count": manual_task_counts.open_manual_tasks,
            }
        )
    if review_counts.pending_review_items:
        risk_items.append(
            {
                "level": "medium",
                "title": "Pending access review items",
                "count": review_counts.pending_review_items,
            }
        )
    if review_counts.review_items_needing_investigation:
        risk_items.append(
            {
                "level": "high",
                "title": "Access review items need investigation",
                "count": review_counts.review_items_needing_investigation,
            }
        )
    if overdue_secret_rotations:
        risk_items.append({"level": "high", "title": "Overdue secret rotations", "count": overdue_secret_rotations})
    if open_offboarding_plans:
        risk_items.append({"level": "critical", "title": "Open offboarding plans", "count": open_offboarding_plans})
    if not risk_items:
        risk_items.append({"level": "low", "title": "No critical access risks", "count": 0})

    return DashboardOut(
        active_employees=active_employees or 0,
        active_grants=active_grants or 0,
        pending_requests=pending_requests or 0,
        active_review_campaigns=review_counts.active_review_campaigns,
        pending_review_items=review_counts.pending_review_items,
        review_items_needing_investigation=review_counts.review_items_needing_investigation,
        overdue_secret_rotations=overdue_secret_rotations or 0,
        critical_services=critical_services or 0,
        open_offboarding_plans=open_offboarding_plans or 0,
        expiring_grants=expiring_grants or 0,
        expired_active_grants=expired_active_grants or 0,
        pending_revocations=pending_revocations or 0,
        open_revocation_requests=revocation_counts.open_revocation_requests,
        revocation_requests_pending_approval=revocation_counts.revocation_requests_pending_approval,
        revocation_requests_pending_action=revocation_counts.revocation_requests_pending_action,
        open_manual_tasks=manual_task_counts.open_manual_tasks,
        overdue_manual_tasks=manual_task_counts.overdue_manual_tasks,
        my_manual_tasks=manual_task_counts.my_manual_tasks,
        risk_items=risk_items,
    )

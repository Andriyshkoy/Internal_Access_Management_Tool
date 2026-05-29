from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload, selectinload

from app import access_revocation_requests
from app.audit import audit
from app.models import (
    AccessGrant,
    AccessReviewCampaign,
    AccessReviewCampaignStatus,
    AccessReviewItem,
    AccessReviewItemDecision,
    AccessReviewReviewerType,
    AccessRevocationReasonCode,
    AccessRevocationSource,
    Employee,
    GrantStatus,
    Service,
    UserRole,
)
from app.notifications import (
    publish_access_review_assigned,
    publish_access_review_item_decided,
    publish_access_review_revoke_requested,
)
from app.policies import ensure_write_actor
from app.schemas import (
    AccessReviewCampaignCreate,
    AccessReviewCampaignOut,
    AccessReviewDecision,
    AccessReviewProgressOut,
)

FULL_REVIEW_ROLES = {UserRole.SECURITY_ADMIN.value, UserRole.AUDITOR.value}
ACTIVE_REVIEW_STATUSES = {AccessReviewCampaignStatus.DRAFT.value, AccessReviewCampaignStatus.ACTIVE.value}


@dataclass(frozen=True)
class DashboardReviewCounts:
    active_review_campaigns: int
    pending_review_items: int
    review_items_needing_investigation: int


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def campaign_options():
    return (
        joinedload(AccessReviewCampaign.created_by).joinedload(Employee.department),
        selectinload(AccessReviewCampaign.items).joinedload(AccessReviewItem.reviewer).joinedload(Employee.department),
        selectinload(AccessReviewCampaign.items).joinedload(AccessReviewItem.decided_by).joinedload(Employee.department),
        selectinload(AccessReviewCampaign.items)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.employee)
        .joinedload(Employee.department),
        selectinload(AccessReviewCampaign.items)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.service)
        .joinedload(Service.owner)
        .joinedload(Employee.department),
        selectinload(AccessReviewCampaign.items)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.service)
        .selectinload(Service.access_levels),
        selectinload(AccessReviewCampaign.items)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.access_level),
        selectinload(AccessReviewCampaign.items)
        .joinedload(AccessReviewItem.grant)
        .joinedload(AccessGrant.revoked_by)
        .joinedload(Employee.department),
    )


def activation_grant_options():
    return (
        joinedload(AccessGrant.employee).joinedload(Employee.department),
        joinedload(AccessGrant.employee).joinedload(Employee.manager),
        joinedload(AccessGrant.service).joinedload(Service.owner).joinedload(Employee.department),
        joinedload(AccessGrant.access_level),
    )


def is_full_review_user(user: Employee) -> bool:
    return user.role in FULL_REVIEW_ROLES


def visible_item_filter(user: Employee):
    return or_(
        AccessReviewItem.reviewer_id == user.id,
        AccessReviewItem.grant.has(AccessGrant.employee_id == user.id),
    )


def scope_campaigns(statement, user: Employee):
    if is_full_review_user(user):
        return statement
    return statement.where(AccessReviewCampaign.items.any(visible_item_filter(user)))


def visible_items_for_user(campaign: AccessReviewCampaign, user: Employee) -> list[AccessReviewItem]:
    if is_full_review_user(user):
        return list(campaign.items)
    return [
        item
        for item in campaign.items
        if item.reviewer_id == user.id or item.grant.employee_id == user.id
    ]


def calculate_progress(items: list[AccessReviewItem]) -> AccessReviewProgressOut:
    keep_items = 0
    revoke_items = 0
    needs_investigation_items = 0
    decided_items = 0
    for item in items:
        if item.decision is None:
            continue
        decided_items += 1
        if item.decision == AccessReviewItemDecision.KEEP.value:
            keep_items += 1
        elif item.decision == AccessReviewItemDecision.REVOKE.value:
            revoke_items += 1
        elif item.decision == AccessReviewItemDecision.NEEDS_INVESTIGATION.value:
            needs_investigation_items += 1

    total_items = len(items)
    return AccessReviewProgressOut(
        total_items=total_items,
        decided_items=decided_items,
        unresolved_items=total_items - decided_items,
        keep_items=keep_items,
        revoke_items=revoke_items,
        needs_investigation_items=needs_investigation_items,
    )


def campaign_to_out(campaign: AccessReviewCampaign, user: Employee) -> AccessReviewCampaignOut:
    items = visible_items_for_user(campaign, user)
    return AccessReviewCampaignOut(
        id=campaign.id,
        name=campaign.name,
        description=campaign.description,
        status=campaign.status,
        scope=campaign.scope,
        due_at=campaign.due_at,
        created_at=campaign.created_at,
        updated_at=campaign.updated_at,
        activated_at=campaign.activated_at,
        completed_at=campaign.completed_at,
        cancelled_at=campaign.cancelled_at,
        created_by=campaign.created_by,
        progress=calculate_progress(items),
        items=items,
    )


def list_campaigns(
    db: Session,
    user: Employee,
    status_filter: str | None,
) -> list[AccessReviewCampaignOut]:
    statement = scope_campaigns(select(AccessReviewCampaign), user).options(*campaign_options())
    if status_filter:
        try:
            normalized_status = AccessReviewCampaignStatus(status_filter).value
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unsupported campaign status",
            ) from exc
        statement = statement.where(AccessReviewCampaign.status == normalized_status)
    statement = statement.order_by(AccessReviewCampaign.created_at.desc())
    campaigns = list(db.execute(statement).unique().scalars())
    return [campaign_to_out(campaign, user) for campaign in campaigns]


def get_campaign_or_404(db: Session, campaign_id: str, user: Employee) -> AccessReviewCampaign:
    campaign = db.scalar(
        scope_campaigns(select(AccessReviewCampaign), user)
        .where(AccessReviewCampaign.id == campaign_id)
        .options(*campaign_options())
        .execution_options(populate_existing=True)
    )
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access review campaign not found")
    return campaign


def ensure_security_admin(user: Employee) -> None:
    ensure_write_actor(user)
    if user.role != UserRole.SECURITY_ADMIN.value:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Security admin access required")


def normalized_scope(payload: AccessReviewCampaignCreate) -> dict[str, Any]:
    reviewer_types = [reviewer_type.value for reviewer_type in payload.reviewer_types]
    return {
        "service_ids": payload.service_ids or [],
        "reviewer_types": reviewer_types,
    }


def create_campaign(
    db: Session,
    payload: AccessReviewCampaignCreate,
    actor: Employee,
) -> AccessReviewCampaign:
    ensure_security_admin(actor)
    if payload.service_ids:
        found_service_ids = set(
            db.scalars(select(Service.id).where(Service.id.in_(payload.service_ids)))
        )
        missing = sorted(set(payload.service_ids) - found_service_ids)
        if missing:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service not found")

    campaign = AccessReviewCampaign(
        name=payload.name.strip(),
        description=payload.description.strip(),
        status=AccessReviewCampaignStatus.DRAFT.value,
        scope_json=normalized_scope(payload),
        due_at=normalize_utc(payload.due_at),
        created_by_id=actor.id,
    )
    db.add(campaign)
    db.flush()
    audit(
        db,
        actor,
        "access_review_campaign.created",
        "access_review_campaign",
        campaign.id,
        f"Created access review campaign {campaign.name}",
        {"scope": campaign.scope},
    )
    return campaign


def reviewer_id_for(grant: AccessGrant, reviewer_type: str) -> str | None:
    if reviewer_type == AccessReviewReviewerType.SERVICE_OWNER.value:
        return grant.service.owner_id
    if reviewer_type == AccessReviewReviewerType.MANAGER.value:
        return grant.employee.manager_id
    return None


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
        },
        "access_level": {
            "id": grant.access_level_id,
            "name": grant.access_level.name,
            "risk_score": grant.access_level.risk_score,
        },
    }


def active_reviewer_ids(db: Session, reviewer_ids: set[str | None]) -> set[str]:
    ids = {reviewer_id for reviewer_id in reviewer_ids if reviewer_id}
    if not ids:
        return set()
    return set(
        db.scalars(
            select(Employee.id).where(
                Employee.id.in_(ids),
                Employee.status == "active",
            )
        )
    )


def activate_campaign(
    db: Session,
    campaign_id: str,
    actor: Employee,
) -> AccessReviewCampaign:
    ensure_security_admin(actor)
    campaign = get_campaign_or_404(db, campaign_id, actor)
    if campaign.status != AccessReviewCampaignStatus.DRAFT.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Campaign is not draft")

    scope = campaign.scope
    service_ids = scope.get("service_ids") or []
    reviewer_types = scope.get("reviewer_types") or [
        AccessReviewReviewerType.SERVICE_OWNER.value,
        AccessReviewReviewerType.MANAGER.value,
    ]
    reviewer_types = list(dict.fromkeys(reviewer_types))

    grant_statement = (
        select(AccessGrant)
        .where(AccessGrant.status == GrantStatus.ACTIVE.value)
        .options(*activation_grant_options())
        .order_by(AccessGrant.granted_at.asc())
    )
    if service_ids:
        grant_statement = grant_statement.where(AccessGrant.service_id.in_(service_ids))
    grants = list(db.execute(grant_statement).unique().scalars())
    if not grants:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No active grants matched campaign scope")

    candidate_reviewer_ids: set[str | None] = set()
    for grant in grants:
        for reviewer_type in reviewer_types:
            candidate_reviewer_ids.add(reviewer_id_for(grant, reviewer_type))
    available_reviewer_ids = active_reviewer_ids(db, candidate_reviewer_ids)

    items: list[AccessReviewItem] = []
    for grant in grants:
        for reviewer_type in reviewer_types:
            reviewer_id = reviewer_id_for(grant, reviewer_type)
            if reviewer_id is None or reviewer_id not in available_reviewer_ids:
                continue
            item = AccessReviewItem(
                campaign=campaign,
                grant=grant,
                reviewer_id=reviewer_id,
                reviewer_type=reviewer_type,
                grant_snapshot=grant_snapshot(grant),
            )
            db.add(item)
            items.append(item)

    if not items:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="No active reviewers matched campaign scope")

    now = utc_now()
    campaign.status = AccessReviewCampaignStatus.ACTIVE.value
    campaign.activated_at = now
    campaign.updated_at = now
    db.flush()

    for item in items:
        publish_access_review_assigned(db, campaign, item, actor)

    audit(
        db,
        actor,
        "access_review_campaign.activated",
        "access_review_campaign",
        campaign.id,
        f"Activated access review campaign {campaign.name}",
        {
            "scope": campaign.scope,
            "item_count": len(items),
            "grant_count": len({item.grant_id for item in items}),
        },
    )
    return get_campaign_or_404(db, campaign.id, actor)


def get_item_or_404(campaign: AccessReviewCampaign, item_id: str) -> AccessReviewItem:
    item = next((candidate for candidate in campaign.items if candidate.id == item_id), None)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access review item not found")
    return item


def ensure_can_decide_item(actor: Employee, item: AccessReviewItem) -> bool:
    if actor.role == UserRole.SECURITY_ADMIN.value:
        return True
    ensure_write_actor(actor)
    if item.reviewer_id != actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot decide this review item")
    return False


def mark_grant_pending_revocation(
    db: Session,
    campaign: AccessReviewCampaign,
    item: AccessReviewItem,
    actor: Employee,
    note: str,
) -> None:
    grant = item.grant
    previous_status = grant.status
    revocation_request = access_revocation_requests.create_or_reuse_pending_action_request(
        db,
        grant=grant,
        actor=actor,
        source=AccessRevocationSource.ACCESS_REVIEW.value,
        reason_code=AccessRevocationReasonCode.CAMPAIGN_DECISION.value,
        reason_note=note,
        access_review_item_id=item.id,
    )
    audit(
        db,
        actor,
        "access_review.revoke_requested",
        "access_grant",
        grant.id,
        f"Access review requested revocation for {grant.service.name} access to {grant.employee.email}",
        {
            "campaign_id": campaign.id,
            "item_id": item.id,
            "revocation_request_id": revocation_request.id,
            "previous_status": previous_status,
            "current_status": grant.status,
            "service_id": grant.service_id,
            "access_level_id": grant.access_level_id,
        },
    )
    publish_access_review_revoke_requested(db, campaign, item, actor)


def decide_item(
    db: Session,
    campaign_id: str,
    item_id: str,
    payload: AccessReviewDecision,
    actor: Employee,
) -> AccessReviewCampaign:
    campaign = get_campaign_or_404(db, campaign_id, actor)
    item = get_item_or_404(campaign, item_id)
    is_override = ensure_can_decide_item(actor, item)

    if campaign.status != AccessReviewCampaignStatus.ACTIVE.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Campaign is not active")
    if item.decision is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Review item already has a decision")
    if payload.decision == AccessReviewItemDecision.KEEP and item.grant.employee_id == actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot keep your own access grant")

    now = utc_now()
    item.decision = payload.decision.value
    item.decision_note = payload.note
    item.decided_by_id = actor.id
    item.decided_at = now
    campaign.updated_at = now

    if payload.decision == AccessReviewItemDecision.REVOKE:
        mark_grant_pending_revocation(db, campaign, item, actor, payload.note)

    audit(
        db,
        actor,
        "access_review_item.decided",
        "access_review_item",
        item.id,
        f"Decided {item.reviewer_type} review item for campaign {campaign.name}",
        {
            "campaign_id": campaign.id,
            "grant_id": item.grant_id,
            "decision": item.decision,
            "reviewer_id": item.reviewer_id,
            "override": is_override,
        },
    )
    publish_access_review_item_decided(db, campaign, item, actor, is_override=is_override)
    db.flush()
    return get_campaign_or_404(db, campaign.id, actor)


def unresolved_item_count(db: Session, campaign_id: str) -> int:
    return db.scalar(
        select(func.count())
        .select_from(AccessReviewItem)
        .where(
            AccessReviewItem.campaign_id == campaign_id,
            AccessReviewItem.decision.is_(None),
        )
    ) or 0


def complete_campaign(db: Session, campaign_id: str, actor: Employee) -> AccessReviewCampaign:
    ensure_security_admin(actor)
    campaign = get_campaign_or_404(db, campaign_id, actor)
    if campaign.status != AccessReviewCampaignStatus.ACTIVE.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Campaign is not active")
    unresolved = unresolved_item_count(db, campaign.id)
    if unresolved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Campaign has {unresolved} unresolved review items",
        )
    now = utc_now()
    campaign.status = AccessReviewCampaignStatus.COMPLETED.value
    campaign.completed_at = now
    campaign.updated_at = now
    audit(
        db,
        actor,
        "access_review_campaign.completed",
        "access_review_campaign",
        campaign.id,
        f"Completed access review campaign {campaign.name}",
    )
    db.flush()
    return get_campaign_or_404(db, campaign.id, actor)


def cancel_campaign(db: Session, campaign_id: str, actor: Employee) -> AccessReviewCampaign:
    ensure_security_admin(actor)
    campaign = get_campaign_or_404(db, campaign_id, actor)
    if campaign.status not in ACTIVE_REVIEW_STATUSES:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Campaign cannot be cancelled")
    now = utc_now()
    campaign.status = AccessReviewCampaignStatus.CANCELLED.value
    campaign.cancelled_at = now
    campaign.updated_at = now
    audit(
        db,
        actor,
        "access_review_campaign.cancelled",
        "access_review_campaign",
        campaign.id,
        f"Cancelled access review campaign {campaign.name}",
    )
    db.flush()
    return get_campaign_or_404(db, campaign.id, actor)


def dashboard_review_counts(db: Session, user: Employee) -> DashboardReviewCounts:
    campaign_statement = scope_campaigns(
        select(func.count(func.distinct(AccessReviewCampaign.id))).select_from(AccessReviewCampaign),
        user,
    ).where(AccessReviewCampaign.status == AccessReviewCampaignStatus.ACTIVE.value)
    active_campaigns = db.scalar(campaign_statement) or 0

    pending_statement = (
        select(func.count())
        .select_from(AccessReviewItem)
        .join(AccessReviewItem.campaign)
        .where(
            AccessReviewCampaign.status == AccessReviewCampaignStatus.ACTIVE.value,
            AccessReviewItem.decision.is_(None),
        )
    )
    investigation_statement = (
        select(func.count())
        .select_from(AccessReviewItem)
        .join(AccessReviewItem.campaign)
        .where(
            AccessReviewCampaign.status == AccessReviewCampaignStatus.ACTIVE.value,
            AccessReviewItem.decision == AccessReviewItemDecision.NEEDS_INVESTIGATION.value,
        )
    )
    if not is_full_review_user(user):
        item_visibility = visible_item_filter(user)
        pending_statement = pending_statement.where(item_visibility)
        investigation_statement = investigation_statement.where(item_visibility)

    return DashboardReviewCounts(
        active_review_campaigns=active_campaigns,
        pending_review_items=db.scalar(pending_statement) or 0,
        review_items_needing_investigation=db.scalar(investigation_statement) or 0,
    )

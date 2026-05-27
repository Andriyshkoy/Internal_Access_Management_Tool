from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.access_grants import as_utc, request_is_expired
from app.audit import audit
from app.models import (
    AccessLevel,
    AccessRequest,
    ApprovalDecision,
    ApprovalDecisionValue,
    ApprovalPolicy,
    ApprovalPolicyEffect,
    Employee,
    EmployeeStatus,
    ProvisioningStatus,
    RequestStatus,
    Service,
    UserRole,
)
from app.notifications import (
    publish_approval_step_advanced,
    publish_request_auto_approved,
    publish_request_final_approved,
    publish_request_rejected,
    publish_request_requires_approval,
)
from app.policies import can_manage_service
from app.provisioning import create_job_for_request

STEP_SERVICE_OWNER = "service_owner"
STEP_SECURITY_ADMIN = "security_admin"
STEP_OWNER_OR_SECURITY = "service_owner_or_security_admin"

OPEN_REQUEST_STATUSES = {
    RequestStatus.PENDING.value,
    RequestStatus.APPROVED.value,
}
BACKFILL_EXPIRATION_NOTE = "Expired before provisioning."
TERMINAL_BACKFILL_JOB_STATUSES = {
    ProvisioningStatus.COMPLETED.value,
    ProvisioningStatus.FAILED.value,
    ProvisioningStatus.CANCELED.value,
}


SEEDED_APPROVAL_POLICIES: list[dict[str, Any]] = [
    {
        "name": "Privileged two-step approval",
        "description": "Privileged access requires service owner approval followed by a distinct security admin.",
        "priority": 1000,
        "enabled": True,
        "effect": ApprovalPolicyEffect.REQUIRE_APPROVAL.value,
        "conditions": {
            "any": [
                {"risk_score_gte": 9},
                {"level_name_contains_any": ["admin", "root", "owner", "billing", "highest-risk"]},
            ]
        },
        "approval_steps": [
            {
                "key": "service_owner",
                "kind": STEP_SERVICE_OWNER,
                "label": "Service owner approval",
            },
            {
                "key": "security_admin",
                "kind": STEP_SECURITY_ADMIN,
                "label": "Security admin approval",
                "distinct_from": ["service_owner"],
            },
        ],
    },
    {
        "name": "High risk owner or security approval",
        "description": "High-risk, critical, or secret-bearing access needs an explicit owner or security decision.",
        "priority": 800,
        "enabled": True,
        "effect": ApprovalPolicyEffect.REQUIRE_APPROVAL.value,
        "conditions": {
            "any": [
                {"risk_score_gte": 7},
                {"service_criticality_in": ["high", "critical"]},
                {"contains_secrets": True},
            ]
        },
        "approval_steps": [
            {
                "key": "owner_or_security",
                "kind": STEP_OWNER_OR_SECURITY,
                "label": "Service owner or security approval",
            }
        ],
    },
    {
        "name": "Low risk auto-approve",
        "description": "Low-risk access on non-critical services is approved by policy and queued for provisioning.",
        "priority": 700,
        "enabled": True,
        "effect": ApprovalPolicyEffect.AUTO_APPROVE.value,
        "conditions": {
            "all": [
                {"risk_score_lte": 3},
                {"service_criticality_in": ["low", "medium"]},
                {"contains_secrets": False},
            ]
        },
        "approval_steps": [],
    },
    {
        "name": "Default owner approval",
        "description": "Catch-all approval route for standard access requests.",
        "priority": 0,
        "enabled": True,
        "effect": ApprovalPolicyEffect.REQUIRE_APPROVAL.value,
        "conditions": {},
        "approval_steps": [
            {
                "key": "owner_or_security",
                "kind": STEP_OWNER_OR_SECURITY,
                "label": "Service owner or security approval",
            }
        ],
    },
]


@dataclass
class PolicyEvaluation:
    policy: ApprovalPolicy
    context: dict[str, Any]

    @property
    def effect(self) -> str:
        return self.policy.effect

    @property
    def approval_steps(self) -> list[dict[str, Any]]:
        return normalize_steps(self.policy.approval_steps or [])

    def snapshot(self) -> dict[str, Any]:
        return {
            "policy": {
                "id": self.policy.id,
                "name": self.policy.name,
                "effect": self.policy.effect,
                "priority": self.policy.priority,
            },
            "conditions": deepcopy(self.policy.conditions or {}),
            "approval_steps": deepcopy(self.approval_steps),
            "context": deepcopy(self.context),
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }


def ensure_seed_approval_policies(db: Session) -> None:
    existing = {
        policy.name: policy
        for policy in db.scalars(select(ApprovalPolicy).where(ApprovalPolicy.name.in_(
            [item["name"] for item in SEEDED_APPROVAL_POLICIES]
        )))
    }
    for definition in SEEDED_APPROVAL_POLICIES:
        policy = existing.get(definition["name"])
        if policy is None:
            policy = ApprovalPolicy(name=definition["name"])
            db.add(policy)
        policy.description = definition["description"]
        policy.priority = definition["priority"]
        policy.enabled = definition["enabled"]
        policy.effect = definition["effect"]
        policy.conditions = deepcopy(definition["conditions"])
        policy.approval_steps = deepcopy(definition["approval_steps"])


def policy_context(employee: Employee, service: Service, access_level: AccessLevel) -> dict[str, Any]:
    return {
        "employee_id": employee.id,
        "employee_status": employee.status,
        "service_id": service.id,
        "service_name": service.name,
        "service_criticality": service.criticality,
        "contains_secrets": bool(service.contains_secrets),
        "access_level_id": access_level.id,
        "access_level_name": access_level.name,
        "risk_score": access_level.risk_score,
    }


def evaluate_policy(
    db: Session,
    employee: Employee,
    service: Service,
    access_level: AccessLevel,
) -> PolicyEvaluation:
    context = policy_context(employee, service, access_level)
    policies = list(
        db.scalars(
            select(ApprovalPolicy)
            .where(ApprovalPolicy.enabled.is_(True))
            .order_by(ApprovalPolicy.priority.desc(), ApprovalPolicy.created_at.asc())
        )
    )
    for policy in policies:
        if conditions_match(policy.conditions or {}, context):
            return PolicyEvaluation(policy=policy, context=context)

    ensure_seed_approval_policies(db)
    db.flush()
    fallback = db.scalar(select(ApprovalPolicy).where(ApprovalPolicy.name == "Default owner approval"))
    if fallback is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Default approval policy is not configured",
        )
    return PolicyEvaluation(policy=fallback, context=context)


def conditions_match(conditions: dict[str, Any], context: dict[str, Any]) -> bool:
    if not conditions:
        return True
    if "all" in conditions:
        items = conditions["all"]
        return isinstance(items, list) and all(
            isinstance(item, dict) and conditions_match(item, context) for item in items
        )
    if "any" in conditions:
        items = conditions["any"]
        return isinstance(items, list) and any(
            isinstance(item, dict) and conditions_match(item, context) for item in items
        )
    if "not" in conditions:
        item = conditions["not"]
        return isinstance(item, dict) and not conditions_match(item, context)
    if "risk_score_lte" in conditions:
        return int(context["risk_score"]) <= int(conditions["risk_score_lte"])
    if "risk_score_gte" in conditions:
        return int(context["risk_score"]) >= int(conditions["risk_score_gte"])
    if "service_criticality_in" in conditions:
        return str(context["service_criticality"]) in set(conditions["service_criticality_in"])
    if "contains_secrets" in conditions:
        return bool(context["contains_secrets"]) == bool(conditions["contains_secrets"])
    if "level_name_contains_any" in conditions:
        level_name = str(context["access_level_name"]).lower()
        values = conditions["level_name_contains_any"]
        return isinstance(values, list) and any(str(value).lower() in level_name for value in values)
    return False


def normalize_steps(raw_steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    steps = []
    for index, raw_step in enumerate(raw_steps):
        if not isinstance(raw_step, dict):
            continue
        kind = str(raw_step.get("kind") or STEP_OWNER_OR_SECURITY)
        key = str(raw_step.get("key") or f"step_{index + 1}")
        steps.append(
            {
                "key": key,
                "kind": kind,
                "label": str(raw_step.get("label") or key.replace("_", " ").title()),
                "index": index,
                "distinct_from": [
                    str(item) for item in raw_step.get("distinct_from", []) if isinstance(item, str)
                ],
            }
        )
    return steps


def apply_policy_snapshot(access_request: AccessRequest, evaluation: PolicyEvaluation) -> None:
    access_request.policy_id = evaluation.policy.id
    access_request.policy_name = evaluation.policy.name
    access_request.policy_effect = evaluation.policy.effect
    access_request.policy_snapshot = evaluation.snapshot()
    access_request.approval_decision_summary = summarize_request_decisions(access_request)


def ensure_request_policy_snapshot(db: Session, access_request: AccessRequest) -> None:
    if access_request.policy_snapshot and access_request.policy_effect:
        access_request.approval_decision_summary = summarize_request_decisions(access_request)
        ensure_policy_route_resolvable(db, access_request)
        return
    evaluation = evaluate_policy(db, access_request.employee, access_request.service, access_request.access_level)
    apply_policy_snapshot(access_request, evaluation)
    ensure_policy_route_resolvable(db, access_request)


def approval_steps_for_request(access_request: AccessRequest) -> list[dict[str, Any]]:
    snapshot = access_request.policy_snapshot if isinstance(access_request.policy_snapshot, dict) else {}
    raw_steps = snapshot.get("approval_steps") if isinstance(snapshot, dict) else []
    steps = normalize_steps(raw_steps if isinstance(raw_steps, list) else [])
    if (
        access_request.policy_effect == ApprovalPolicyEffect.REQUIRE_APPROVAL.value
        and not steps
    ):
        return normalize_steps(SEEDED_APPROVAL_POLICIES[-1]["approval_steps"])
    return steps


def approved_step_indexes(access_request: AccessRequest) -> set[int]:
    return {
        decision.step_index
        for decision in access_request.approval_decisions
        if decision.decision == ApprovalDecisionValue.APPROVED.value
    }


def next_required_step(access_request: AccessRequest) -> dict[str, Any] | None:
    if access_request.status != RequestStatus.PENDING.value:
        return None
    if access_request.policy_effect != ApprovalPolicyEffect.REQUIRE_APPROVAL.value:
        return None
    approved_indexes = approved_step_indexes(access_request)
    for step in approval_steps_for_request(access_request):
        if step["index"] not in approved_indexes:
            return step
    return None


def summarize_request_decisions(access_request: AccessRequest) -> dict[str, Any]:
    route = approval_steps_for_request(access_request)
    decisions = [
        {
            "step_key": decision.step_key,
            "step_index": decision.step_index,
            "decision": decision.decision,
            "note": decision.note,
            "actor_id": decision.actor_id,
            "actor_email": decision.actor.email if decision.actor else None,
            "created_at": decision.created_at.isoformat() if decision.created_at else None,
            "metadata": decision.decision_metadata or {},
        }
        for decision in sorted(
            access_request.approval_decisions,
            key=lambda item: (item.step_index, item.created_at or datetime.min.replace(tzinfo=timezone.utc)),
        )
    ]
    next_step = next_required_step(access_request)
    approved_indexes = approved_step_indexes(access_request)
    return {
        "policy_name": access_request.policy_name,
        "effect": access_request.policy_effect,
        "route": route,
        "decisions": decisions,
        "next_step": next_step,
        "route_complete": bool(route) and all(step["index"] in approved_indexes for step in route),
    }


def active_service_owner_ids(db: Session, access_request: AccessRequest) -> set[str]:
    owner_id = access_request.service.owner_id
    if owner_id is None:
        return set()
    owner = db.get(Employee, owner_id)
    if owner is None or owner.status != EmployeeStatus.ACTIVE.value:
        return set()
    return {owner.id}


def active_security_admin_ids(db: Session) -> set[str]:
    return set(
        db.scalars(
            select(Employee.id).where(
                Employee.role == UserRole.SECURITY_ADMIN.value,
                Employee.status == EmployeeStatus.ACTIVE.value,
            )
        )
    )


def candidate_actor_ids_for_step(
    db: Session,
    access_request: AccessRequest,
    step: dict[str, Any],
    security_admin_ids: set[str],
) -> set[str]:
    kind = step["kind"]
    if kind == STEP_SERVICE_OWNER:
        candidate_ids = active_service_owner_ids(db, access_request)
    elif kind == STEP_SECURITY_ADMIN:
        candidate_ids = set(security_admin_ids)
    elif kind == STEP_OWNER_OR_SECURITY:
        candidate_ids = active_service_owner_ids(db, access_request) | set(security_admin_ids)
    else:
        candidate_ids = set()
    return candidate_ids - {access_request.requester_id, access_request.employee_id}


def route_can_be_completed(
    pending_steps: list[tuple[dict[str, Any], set[str]]],
    assigned_actor_by_step_key: dict[str, str],
) -> bool:
    if not pending_steps:
        return True

    step, candidate_ids = pending_steps[0]
    distinct_actor_ids = {
        assigned_actor_by_step_key[step_key]
        for step_key in step.get("distinct_from", [])
        if step_key in assigned_actor_by_step_key
    }
    for candidate_id in candidate_ids - distinct_actor_ids:
        next_assignments = dict(assigned_actor_by_step_key)
        next_assignments[step["key"]] = candidate_id
        if route_can_be_completed(pending_steps[1:], next_assignments):
            return True
    return False


def policy_route_resolvability_error(db: Session, access_request: AccessRequest) -> str | None:
    if access_request.status != RequestStatus.PENDING.value:
        return None
    if access_request.policy_effect != ApprovalPolicyEffect.REQUIRE_APPROVAL.value:
        return None

    route = approval_steps_for_request(access_request)
    if not route:
        return "no approval route is configured"

    security_admin_ids = active_security_admin_ids(db)
    approved_indexes = approved_step_indexes(access_request)
    assigned_actor_by_step_key = {
        decision.step_key: decision.actor_id
        for decision in access_request.approval_decisions
        if decision.decision == ApprovalDecisionValue.APPROVED.value and decision.actor_id
    }
    pending_steps: list[tuple[dict[str, Any], set[str]]] = []
    for step in route:
        if step["index"] in approved_indexes:
            continue
        candidate_ids = candidate_actor_ids_for_step(db, access_request, step, security_admin_ids)
        if not candidate_ids:
            return f"no eligible actor can satisfy {step['label']}"
        pending_steps.append((step, candidate_ids))

    if not route_can_be_completed(pending_steps, assigned_actor_by_step_key):
        return "approval route requires distinct eligible actors, but none are available"
    return None


def ensure_policy_route_resolvable(db: Session, access_request: AccessRequest) -> None:
    error = policy_route_resolvability_error(db, access_request)
    if error is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval route cannot be resolved for this request: {error}",
        )


def ensure_no_duplicate_open_request(
    db: Session,
    employee_id: str,
    service_id: str,
    access_level_id: str,
) -> None:
    existing = db.scalar(
        select(AccessRequest.id).where(
            AccessRequest.employee_id == employee_id,
            AccessRequest.service_id == service_id,
            AccessRequest.access_level_id == access_level_id,
            AccessRequest.status.in_(OPEN_REQUEST_STATUSES),
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Active access request already exists",
        )


def create_access_request_with_policy(
    db: Session,
    requester: Employee,
    employee: Employee,
    service: Service,
    access_level: AccessLevel,
    justification: str,
    expires_at: datetime | None = None,
) -> AccessRequest:
    ensure_no_duplicate_open_request(db, employee.id, service.id, access_level.id)
    evaluation = evaluate_policy(db, employee, service, access_level)
    access_request = AccessRequest(
        requester_id=requester.id,
        employee_id=employee.id,
        service_id=service.id,
        access_level_id=access_level.id,
        justification=justification,
        status=RequestStatus.PENDING.value,
        expires_at=as_utc(expires_at),
    )
    db.add(access_request)
    db.flush()
    apply_policy_snapshot(access_request, evaluation)
    ensure_policy_route_resolvable(db, access_request)

    audit(
        db,
        requester,
        "access_request.created",
        "access_request",
        access_request.id,
        f"Requested {access_level.name} for {employee.email} in {service.name}",
        {
            "policy_name": access_request.policy_name,
            "policy_effect": access_request.policy_effect,
            "expires_at": access_request.expires_at.isoformat() if access_request.expires_at else None,
        },
    )

    materialized = materialize_system_policy_effect(db, access_request)
    access_request.approval_decision_summary = summarize_request_decisions(access_request)
    if (
        not materialized
        and access_request.status == RequestStatus.PENDING.value
        and access_request.policy_effect == ApprovalPolicyEffect.REQUIRE_APPROVAL.value
    ):
        publish_request_requires_approval(db, access_request, requester)
    return access_request


def auto_approve_request(db: Session, access_request: AccessRequest, notify: bool = True) -> None:
    now = datetime.now(timezone.utc)
    access_request.status = RequestStatus.APPROVED.value
    access_request.decided_by_id = None
    access_request.decided_at = now
    access_request.decision_note = f"Auto-approved by policy: {access_request.policy_name}"
    create_job_for_request(db, access_request, None, notify=notify)
    if notify:
        publish_request_auto_approved(db, access_request)
    audit(
        db,
        None,
        "access_request.policy_auto_approved",
        "access_request",
        access_request.id,
        f"Auto-approved request for {access_request.employee.email} by policy {access_request.policy_name}",
        {"policy_id": access_request.policy_id, "policy_name": access_request.policy_name},
    )


def deny_request_by_policy(db: Session, access_request: AccessRequest, notify: bool = True) -> None:
    access_request.status = RequestStatus.REJECTED.value
    access_request.decision_note = f"Denied by policy: {access_request.policy_name}"
    access_request.decided_at = datetime.now(timezone.utc)
    if notify:
        publish_request_rejected(db, access_request, None)
    audit(
        db,
        None,
        "access_request.policy_denied",
        "access_request",
        access_request.id,
        f"Denied request for {access_request.employee.email} by policy {access_request.policy_name}",
        {"policy_id": access_request.policy_id, "policy_name": access_request.policy_name},
    )


def materialize_system_policy_effect(
    db: Session,
    access_request: AccessRequest,
    notify: bool = True,
) -> bool:
    if access_request.status != RequestStatus.PENDING.value:
        return False
    if access_request.policy_effect == ApprovalPolicyEffect.AUTO_APPROVE.value:
        auto_approve_request(db, access_request, notify=notify)
        return True
    if access_request.policy_effect == ApprovalPolicyEffect.DENY.value:
        deny_request_by_policy(db, access_request, notify=notify)
        return True
    return False


def reject_expired_request_for_backfill(
    access_request: AccessRequest,
    now: datetime | None = None,
) -> bool:
    if access_request.status not in OPEN_REQUEST_STATUSES:
        return False
    if not request_is_expired(access_request, now):
        return False

    processed_at = now or datetime.now(timezone.utc)
    access_request.status = RequestStatus.REJECTED.value
    access_request.decision_note = BACKFILL_EXPIRATION_NOTE
    access_request.decided_by_id = None
    access_request.decided_at = processed_at
    access_request.approval_decision_summary = summarize_request_decisions(access_request)

    job = access_request.provisioning_job
    if job is not None and job.status not in TERMINAL_BACKFILL_JOB_STATUSES:
        previous_status = job.status
        job.status = ProvisioningStatus.CANCELED.value
        job.canceled_by_id = None
        job.canceled_at = processed_at
        job.updated_at = processed_at
        job.failure_reason = (
            f"Canceled because temporary access request {access_request.id} expired during backfill"
        )
        job.run_log = [
            *(job.run_log or []),
            {
                "step": "job_canceled",
                "at": processed_at.isoformat(),
                "previous_status": previous_status,
                "reason": job.failure_reason,
            },
        ]
    return True


def ensure_actor_can_decide_request(actor: Employee, access_request: AccessRequest) -> None:
    if access_request.requester_id == actor.id or access_request.employee_id == actor.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot decide your own request")


def ensure_actor_can_decide_step(
    actor: Employee,
    access_request: AccessRequest,
    step: dict[str, Any],
    decision: str,
) -> None:
    ensure_actor_can_decide_request(actor, access_request)
    kind = step["kind"]
    allowed = False
    if kind == STEP_SERVICE_OWNER:
        allowed = access_request.service.owner_id == actor.id
    elif kind == STEP_SECURITY_ADMIN:
        allowed = actor.role == UserRole.SECURITY_ADMIN.value
    elif kind == STEP_OWNER_OR_SECURITY:
        allowed = can_manage_service(actor, access_request.service)

    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot decide this request step")

    if decision == ApprovalDecisionValue.APPROVED.value:
        ensure_distinct_actor(actor, access_request, step)


def ensure_distinct_actor(actor: Employee, access_request: AccessRequest, step: dict[str, Any]) -> None:
    distinct_from = set(step.get("distinct_from") or [])
    if not distinct_from:
        return
    for decision in access_request.approval_decisions:
        if (
            decision.decision == ApprovalDecisionValue.APPROVED.value
            and decision.step_key in distinct_from
            and decision.actor_id == actor.id
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="A distinct approver is required for this policy step",
            )


def submit_policy_decision(
    db: Session,
    access_request: AccessRequest,
    actor: Employee,
    decision: str,
    note: str,
) -> bool:
    ensure_request_policy_snapshot(db, access_request)
    if access_request.status != RequestStatus.PENDING.value:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Request is not pending")

    if access_request.policy_effect == ApprovalPolicyEffect.AUTO_APPROVE.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Auto-approved policy requests are processed by the policy engine",
        )

    if access_request.policy_effect == ApprovalPolicyEffect.DENY.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Denied policy requests are processed by the policy engine",
        )

    step = next_required_step(access_request)
    if step is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Request has no pending approval step",
        )
    ensure_actor_can_decide_step(actor, access_request, step, decision)

    approval_decision = ApprovalDecision(
        request_id=access_request.id,
        step_key=step["key"],
        step_index=step["index"],
        decision=decision,
        note=note,
        actor_id=actor.id,
        decision_metadata={
            "step_kind": step["kind"],
            "policy_id": access_request.policy_id,
            "policy_name": access_request.policy_name,
        },
    )
    access_request.approval_decisions.append(approval_decision)
    db.add(approval_decision)
    db.flush()

    now = datetime.now(timezone.utc)
    if decision == ApprovalDecisionValue.REJECTED.value:
        access_request.status = RequestStatus.REJECTED.value
        access_request.decision_note = note
        access_request.decided_by_id = actor.id
        access_request.decided_at = now
        access_request.approval_decision_summary = summarize_request_decisions(access_request)
        publish_request_rejected(db, access_request, actor)
        return True

    if next_required_step(access_request) is None:
        access_request.status = RequestStatus.APPROVED.value
        access_request.decision_note = note
        access_request.decided_by_id = actor.id
        access_request.decided_at = now
        create_job_for_request(db, access_request, actor)
        access_request.approval_decision_summary = summarize_request_decisions(access_request)
        publish_request_final_approved(db, access_request, actor)
        return True

    access_request.approval_decision_summary = summarize_request_decisions(access_request)
    publish_approval_step_advanced(db, access_request, actor)
    return False


def backfill_access_request_policies(db: Session) -> None:
    result = db.execute(
        select(AccessRequest).options(
            selectinload(AccessRequest.employee),
            selectinload(AccessRequest.service),
            selectinload(AccessRequest.access_level),
            selectinload(AccessRequest.approval_decisions).selectinload(ApprovalDecision.actor),
            selectinload(AccessRequest.provisioning_job),
        )
    )
    for access_request in result.scalars():
        if reject_expired_request_for_backfill(access_request):
            continue
        if not access_request.policy_snapshot or not access_request.policy_effect:
            evaluation = evaluate_policy(
                db,
                access_request.employee,
                access_request.service,
                access_request.access_level,
            )
            apply_policy_snapshot(access_request, evaluation)
        else:
            access_request.approval_decision_summary = summarize_request_decisions(access_request)
        ensure_policy_route_resolvable(db, access_request)
        if materialize_system_policy_effect(db, access_request, notify=False):
            access_request.approval_decision_summary = summarize_request_decisions(access_request)

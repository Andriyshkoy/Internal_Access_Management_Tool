from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import (
    AccessReviewItemDecision,
    AccessReviewReviewerType,
    AccessRevocationReasonCode,
    ManualTaskPriority,
    ManualTaskType,
    UserRole,
)


def stripped_min_length(value: Any, *, field_name: str, min_length: int) -> Any:
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    if len(stripped) < min_length:
        raise ValueError(f"{field_name} must be at least {min_length} characters")
    return stripped


class LoginRequest(BaseModel):
    email: str
    password: str

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime | None = None
    session_id: str | None = None
    auth_method: str | None = None
    provider_key: str | None = None
    mfa_required: bool = False
    mfa_status: str = "not_required"


class AuthProviderPublic(BaseModel):
    key: str
    provider_type: str
    display_name: str
    enabled: bool
    mfa_required: bool = False
    readiness_only: bool = True


class AuthMfaReadinessOut(BaseModel):
    available: bool = False
    readiness_only: bool = True
    required: bool = False


class AuthConfigOut(BaseModel):
    auth_mode: str
    password_login_enabled: bool
    demo_accounts_enabled: bool
    providers: list[AuthProviderPublic] = []
    mfa: AuthMfaReadinessOut


class MockOidcCallbackRequest(BaseModel):
    provider_key: str = "mock-corporate"
    email: str
    external_subject: str | None = None
    claims: dict[str, Any] = Field(default_factory=dict)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("provider_key")
    @classmethod
    def normalize_provider_key(cls, value: str) -> str:
        return value.strip().lower()


class AuthSessionOut(BaseModel):
    session_id: str
    employee_id: str
    auth_method: str
    provider_key: str | None = None
    mfa_required: bool
    mfa_status: str
    external_subject: str | None = None
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None


class AuthProviderOut(BaseModel):
    id: str
    key: str
    provider_type: str
    display_name: str
    enabled: bool
    issuer_url: str | None = None
    client_id: str | None = None
    scopes: list[str] = []
    email_claim: str
    subject_claim: str
    groups_claim: str | None = None
    role_mapping: dict[str, Any] = {}
    enforce_role_mapping: bool
    allowed_domains: list[str] = []
    mfa_required: bool
    mfa_claim: str | None = None
    mfa_satisfied_values: list[str] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuthLogoutOut(BaseModel):
    revoked: bool


class DepartmentOut(BaseModel):
    id: str
    name: str
    description: str

    model_config = ConfigDict(from_attributes=True)


class EmployeeOut(BaseModel):
    id: str
    full_name: str
    email: str
    title: str
    role: str
    status: str
    department: DepartmentOut | None = None
    manager_id: str | None = None

    model_config = ConfigDict(from_attributes=True)


class EmployeeCreate(BaseModel):
    full_name: str
    email: str
    title: str
    role: UserRole = UserRole.EMPLOYEE
    department_id: str | None = None
    manager_id: str | None = None
    password: str = Field(min_length=8)


class AccessLevelOut(BaseModel):
    id: str
    service_id: str
    name: str
    description: str
    risk_score: int

    model_config = ConfigDict(from_attributes=True)


class ServiceOut(BaseModel):
    id: str
    name: str
    category: str
    description: str
    criticality: str
    connector_type: str
    provisioning_type: str
    requires_approval: bool
    contains_secrets: bool
    owner: EmployeeOut
    access_levels: list[AccessLevelOut] = []

    model_config = ConfigDict(from_attributes=True)


class AccessGrantOut(BaseModel):
    id: str
    request_id: str | None = None
    status: str
    reason: str
    granted_at: datetime
    revoked_at: datetime | None = None
    expires_at: datetime | None = None
    expiration_processed_at: datetime | None = None
    revocation_reason: str = ""
    employee: EmployeeOut
    service: ServiceOut
    access_level: AccessLevelOut
    revoked_by: EmployeeOut | None = None

    @field_validator("revocation_reason", mode="before")
    @classmethod
    def normalize_revocation_reason(cls, value: str | None) -> str:
        return value or ""

    model_config = ConfigDict(from_attributes=True)


class AccessReviewCampaignCreate(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = ""
    due_at: datetime | None = None
    service_ids: list[str] | None = None
    reviewer_types: list[AccessReviewReviewerType] = Field(
        default_factory=lambda: [
            AccessReviewReviewerType.SERVICE_OWNER,
            AccessReviewReviewerType.MANAGER,
        ],
        min_length=1,
    )

    @field_validator("due_at", mode="before")
    @classmethod
    def reject_date_only_due_at(cls, value: Any) -> Any:
        if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
            raise ValueError("due_at must be a timezone-aware datetime")
        return value

    @field_validator("due_at")
    @classmethod
    def require_timezone_aware_due_at(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("due_at must be a timezone-aware datetime")
        return value

    @field_validator("reviewer_types")
    @classmethod
    def require_unique_reviewer_types(
        cls,
        value: list[AccessReviewReviewerType],
    ) -> list[AccessReviewReviewerType]:
        values = [reviewer_type.value for reviewer_type in value]
        if len(values) != len(set(values)):
            raise ValueError("reviewer_types must be unique")
        return value

    @field_validator("service_ids")
    @classmethod
    def normalize_service_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        normalized = [item for item in dict.fromkeys(value) if item]
        return normalized or None

    @field_validator("description")
    @classmethod
    def normalize_description(cls, value: str | None) -> str:
        return value or ""


class AccessReviewDecision(BaseModel):
    decision: AccessReviewItemDecision
    note: str = Field(min_length=1, max_length=2000)

    @field_validator("note")
    @classmethod
    def normalize_note(cls, value: str) -> str:
        note = value.strip()
        if not note:
            raise ValueError("note is required")
        return note


class AccessReviewProgressOut(BaseModel):
    total_items: int
    decided_items: int
    unresolved_items: int
    keep_items: int
    revoke_items: int
    needs_investigation_items: int


class AccessReviewItemOut(BaseModel):
    id: str
    campaign_id: str
    grant_id: str
    reviewer_type: str
    decision: str | None = None
    decision_note: str = ""
    decided_at: datetime | None = None
    grant_snapshot: dict[str, Any]
    reviewer: EmployeeOut
    decided_by: EmployeeOut | None = None
    grant: AccessGrantOut

    @field_validator("decision_note", mode="before")
    @classmethod
    def normalize_decision_note(cls, value: str | None) -> str:
        return value or ""

    model_config = ConfigDict(from_attributes=True)


class AccessReviewCampaignOut(BaseModel):
    id: str
    name: str
    description: str
    status: str
    scope: dict[str, Any]
    due_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    activated_at: datetime | None = None
    completed_at: datetime | None = None
    cancelled_at: datetime | None = None
    created_by: EmployeeOut
    progress: AccessReviewProgressOut
    items: list[AccessReviewItemOut] = []

    model_config = ConfigDict(from_attributes=True)


class AccessRequestCreate(BaseModel):
    employee_id: str
    service_id: str
    access_level_id: str
    justification: str = Field(min_length=8)
    expires_at: datetime | None = None

    @field_validator("expires_at", mode="before")
    @classmethod
    def reject_date_only_expiry(cls, value: Any) -> Any:
        if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
            raise ValueError("expires_at must be a timezone-aware datetime")
        return value

    @field_validator("expires_at")
    @classmethod
    def require_timezone_aware_expiry(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("expires_at must be a timezone-aware datetime")
        return value


class AccessRequestDecision(BaseModel):
    note: str = ""


class AccessGrantRevoke(BaseModel):
    reason: str = Field(default="Access revoked", min_length=3)


class AccessRevocationRequestCreate(BaseModel):
    grant_id: str
    reason_code: AccessRevocationReasonCode
    reason_note: str = Field(default="", max_length=2000)
    suppress_target_notification: bool = False
    emergency: bool = False

    @field_validator("reason_note")
    @classmethod
    def normalize_reason_note(cls, value: str | None) -> str:
        return (value or "").strip()


class AccessRevocationRequestDecision(BaseModel):
    note: str = Field(default="", max_length=2000)

    @field_validator("note")
    @classmethod
    def normalize_note(cls, value: str | None) -> str:
        return (value or "").strip()


class AccessRevocationRequestExecute(BaseModel):
    evidence_note: str = Field(min_length=3, max_length=2000)
    external_reference: str = Field(default="", max_length=300)

    @field_validator("evidence_note", mode="before")
    @classmethod
    def normalize_evidence_note(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="evidence_note", min_length=3)

    @field_validator("external_reference")
    @classmethod
    def normalize_external_reference(cls, value: str | None) -> str:
        return (value or "").strip()


class ApprovalDecisionOut(BaseModel):
    id: str
    step_key: str
    step_index: int
    decision: str
    note: str
    created_at: datetime
    decision_metadata: dict[str, Any]
    actor: EmployeeOut | None = None

    model_config = ConfigDict(from_attributes=True)


class AccessRequestOut(BaseModel):
    id: str
    justification: str
    status: str
    decision_note: str
    created_at: datetime
    decided_at: datetime | None = None
    completed_at: datetime | None = None
    expires_at: datetime | None = None
    requester: EmployeeOut
    employee: EmployeeOut
    service: ServiceOut
    access_level: AccessLevelOut
    decided_by: EmployeeOut | None = None
    completed_by: EmployeeOut | None = None
    policy_id: str | None = None
    policy_name: str | None = None
    policy_effect: str | None = None
    policy_snapshot: dict[str, Any] | None = None
    approval_decision_summary: dict[str, Any] | None = None
    approval_decisions: list[ApprovalDecisionOut] = []

    model_config = ConfigDict(from_attributes=True)


class AccessRevocationRequestOut(BaseModel):
    id: str
    access_grant_id: str
    status: str
    source: str
    reason_code: str
    reason_note: str = ""
    priority: str
    suppress_target_notification: bool
    policy_snapshot: dict[str, Any] | None = None
    decision_note: str = ""
    evidence_note: str = ""
    external_reference: str = ""
    access_review_item_id: str | None = None
    requested_at: datetime
    approved_at: datetime | None = None
    rejected_at: datetime | None = None
    canceled_at: datetime | None = None
    completed_at: datetime | None = None
    failed_at: datetime | None = None
    grant_snapshot: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime
    requester: EmployeeOut | None = None
    employee: EmployeeOut
    service: ServiceOut
    access_level: AccessLevelOut
    approved_by: EmployeeOut | None = None
    rejected_by: EmployeeOut | None = None
    canceled_by: EmployeeOut | None = None
    completed_by: EmployeeOut | None = None
    access_grant: AccessGrantOut

    @field_validator(
        "reason_note",
        "decision_note",
        "evidence_note",
        "external_reference",
        mode="before",
    )
    @classmethod
    def normalize_optional_text(cls, value: str | None) -> str:
        return value or ""

    model_config = ConfigDict(from_attributes=True)


class ProvisioningJobOut(BaseModel):
    id: str
    provisioning_type: str
    status: str
    run_log: list[dict[str, Any]]
    failure_reason: str
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    canceled_at: datetime | None = None
    access_request: AccessRequestOut
    created_by: EmployeeOut | None = None
    ran_by: EmployeeOut | None = None
    completed_by: EmployeeOut | None = None
    canceled_by: EmployeeOut | None = None

    model_config = ConfigDict(from_attributes=True)


def reject_date_only_datetime(value: Any, *, field_name: str) -> Any:
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        raise ValueError(f"{field_name} must be a timezone-aware datetime")
    return value


def require_timezone_aware_datetime(value: datetime | None, *, field_name: str) -> datetime | None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError(f"{field_name} must be a timezone-aware datetime")
    return value


class ManualTaskCreate(BaseModel):
    task_type: ManualTaskType
    priority: ManualTaskPriority = ManualTaskPriority.MEDIUM
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    due_at: datetime | None = None
    assignee_id: str | None = None
    dedupe_key: str | None = Field(default=None, max_length=240)

    @field_validator("due_at", mode="before")
    @classmethod
    def reject_date_only_due_at(cls, value: Any) -> Any:
        return reject_date_only_datetime(value, field_name="due_at")

    @field_validator("due_at")
    @classmethod
    def require_timezone_aware_due_at(cls, value: datetime | None) -> datetime | None:
        return require_timezone_aware_datetime(value, field_name="due_at")


class ManualTaskComplete(BaseModel):
    evidence_note: str = Field(min_length=3, max_length=2000)
    external_reference: str = Field(default="", max_length=300)

    @field_validator("evidence_note", mode="before")
    @classmethod
    def normalize_evidence_note(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="evidence_note", min_length=3)


class ManualTaskReject(BaseModel):
    evidence_note: str = Field(min_length=3, max_length=2000)
    external_reference: str = Field(default="", max_length=300)

    @field_validator("evidence_note", mode="before")
    @classmethod
    def normalize_evidence_note(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="evidence_note", min_length=3)


class ManualTaskEscalate(BaseModel):
    escalation_reason: str = Field(min_length=3, max_length=2000)
    external_reference: str = Field(default="", max_length=300)

    @field_validator("escalation_reason", mode="before")
    @classmethod
    def normalize_escalation_reason(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="escalation_reason", min_length=3)


class ManualTaskCancel(BaseModel):
    evidence_note: str = Field(default="Canceled", min_length=3, max_length=2000)
    external_reference: str = Field(default="", max_length=300)

    @field_validator("evidence_note", mode="before")
    @classmethod
    def normalize_evidence_note(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="evidence_note", min_length=3)


class ManualTaskOut(BaseModel):
    id: str
    task_type: str
    status: str
    priority: str
    title: str
    description: str
    due_at: datetime | None = None
    assignee_id: str | None = None
    created_by_id: str | None = None
    completed_by_id: str | None = None
    completed_at: datetime | None = None
    rejected_at: datetime | None = None
    escalated_at: datetime | None = None
    canceled_at: datetime | None = None
    evidence_note: str = ""
    external_reference: str = ""
    escalation_reason: str = ""
    dedupe_key: str | None = None
    created_at: datetime
    updated_at: datetime
    provisioning_job_id: str | None = None
    access_request_id: str | None = None
    access_grant_id: str | None = None
    access_review_item_id: str | None = None
    access_revocation_request_id: str | None = None
    lifecycle_plan_id: str | None = None
    secret_id: str | None = None
    assignee: EmployeeOut | None = None
    created_by: EmployeeOut | None = None
    completed_by: EmployeeOut | None = None

    model_config = ConfigDict(from_attributes=True)


class LifecyclePlanCreate(BaseModel):
    employee_id: str


class LifecyclePlanOut(BaseModel):
    id: str
    plan_type: str
    status: str
    checklist: list[dict[str, Any]]
    created_at: datetime
    completed_at: datetime | None = None
    employee: EmployeeOut
    created_by: EmployeeOut

    model_config = ConfigDict(from_attributes=True)


class NotificationOut(BaseModel):
    id: str
    recipient_id: str
    actor_id: str | None = None
    event_type: str
    severity: str
    title: str
    body: str
    entity_type: str
    entity_id: str
    target_section: str
    action_url: str | None = None
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        validation_alias="metadata_json",
        serialization_alias="metadata",
    )
    dedupe_key: str | None = None
    read_at: datetime | None = None
    created_at: datetime
    actor: EmployeeOut | None = None

    model_config = ConfigDict(from_attributes=True)


class NotificationUnreadCountOut(BaseModel):
    unread_count: int


class NotificationReadAllOut(BaseModel):
    updated: int
    unread_count: int


class NotificationDeliveryOut(BaseModel):
    id: str
    notification_id: str
    channel: str
    recipient_address: str
    status: str
    payload: dict[str, Any]
    provider_message_id: str | None = None
    attempts: int
    error: str
    created_at: datetime
    sent_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class AccessExpirationProcessOut(BaseModel):
    processed_at: datetime
    processed_grants: int
    expired_requests: int
    canceled_jobs: int
    grant_ids: list[str]
    request_ids: list[str]
    job_ids: list[str]


class SecretCreate(BaseModel):
    service_id: str
    name: str
    kind: str
    value: str = Field(min_length=4)
    rotation_due_at: datetime | None = None
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3660)
    force_rotation_after_reveal: bool = False


class SecretRevealRequest(BaseModel):
    reason: str = Field(min_length=8)
    acknowledged_sensitive_access: Literal[True]

    @field_validator("reason", mode="before")
    @classmethod
    def normalize_reason(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="reason", min_length=8)


class SecretRotate(BaseModel):
    value: str = Field(min_length=4)
    rotation_due_at: datetime | None = None
    reason: str = Field(min_length=8)

    @field_validator("reason", mode="before")
    @classmethod
    def normalize_reason(cls, value: Any) -> Any:
        return stripped_min_length(value, field_name="reason", min_length=8)


class SecretOut(BaseModel):
    id: str
    service: ServiceOut
    owner: EmployeeOut
    name: str
    kind: str
    masked_hint: str
    key_version: str
    current_version: int
    rotation_status: str = "ok"
    rotation_due_at: datetime | None = None
    rotation_required_at: datetime | None = None
    rotation_required_reason: str = ""
    last_rotated_at: datetime | None = None
    force_rotation_after_reveal: bool = False
    last_revealed_at: datetime | None = None
    created_at: datetime
    can_reveal: bool = False
    can_rotate: bool = False

    model_config = ConfigDict(from_attributes=True)


class SecretRevealOut(BaseModel):
    id: str
    value: str
    revealed_at: datetime
    current_version: int
    lease_expires_at: datetime | None = None
    read_once_consumed: bool = False
    rotation_required: bool = False


class SecretVersionOut(BaseModel):
    id: str
    version_number: int
    key_version: str
    masked_hint: str
    created_at: datetime
    created_by: EmployeeOut | None = None
    rotation_due_at: datetime | None = None
    rotation_reason: str = ""
    is_current: bool = False

    model_config = ConfigDict(from_attributes=True)


class AuditEventOut(BaseModel):
    id: str
    action: str
    category: str
    entity_type: str
    entity_id: str
    summary: str
    event_metadata: dict[str, Any]
    created_at: datetime
    actor_session_id: str | None = None
    actor_auth_method: str | None = None
    actor_provider_key: str | None = None
    actor_mfa_status: str | None = None
    correlation_id: str | None = None
    idempotency_key: str | None = None
    request_method: str | None = None
    request_path: str | None = None
    client_ip: str | None = None
    chain_index: int | None = None
    previous_hash: str | None = None
    event_hash: str | None = None
    hash_algorithm: str | None = None
    integrity_version: int | None = None
    actor: EmployeeOut | None = None

    model_config = ConfigDict(from_attributes=True)


class AuditIntegrityOut(BaseModel):
    valid: bool
    checked_events: int
    first_event_id: str | None = None
    last_event_id: str | None = None
    last_chain_index: int | None = None
    last_event_hash: str | None = None
    broken_event_id: str | None = None
    broken_chain_index: int | None = None
    broken_reason: str | None = None
    verified_at: datetime


class DashboardOut(BaseModel):
    active_employees: int
    active_grants: int
    pending_requests: int
    active_review_campaigns: int
    pending_review_items: int
    review_items_needing_investigation: int
    overdue_secret_rotations: int
    critical_services: int
    open_offboarding_plans: int
    expiring_grants: int
    expired_active_grants: int
    pending_revocations: int
    open_revocation_requests: int
    revocation_requests_pending_approval: int
    revocation_requests_pending_action: int
    open_manual_tasks: int
    overdue_manual_tasks: int
    my_manual_tasks: int
    risk_items: list[dict[str, Any]]


class ConnectorRunOut(BaseModel):
    id: str
    status: str
    message: str
    pending_actions: list[dict[str, Any]]
    last_synced_at: datetime
    service: ServiceOut

    model_config = ConfigDict(from_attributes=True)

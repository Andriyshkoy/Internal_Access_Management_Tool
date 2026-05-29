from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from uuid import uuid4

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def new_id() -> str:
    return uuid4().hex


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UserRole(StrEnum):
    SECURITY_ADMIN = "security_admin"
    HR = "hr"
    MANAGER = "manager"
    SERVICE_OWNER = "service_owner"
    EMPLOYEE = "employee"
    AUDITOR = "auditor"


class EmployeeStatus(StrEnum):
    ACTIVE = "active"
    INVITED = "invited"
    OFFBOARDING = "offboarding"
    TERMINATED = "terminated"


class ServiceCriticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RequestStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    COMPLETED = "completed"


class ApprovalPolicyEffect(StrEnum):
    AUTO_APPROVE = "auto_approve"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


class ApprovalDecisionValue(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class GrantStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    PENDING_REVOCATION = "pending_revocation"


class AccessRevocationRequestStatus(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    PENDING_ACTION = "pending_action"
    COMPLETED = "completed"
    REJECTED = "rejected"
    CANCELED = "canceled"
    FAILED = "failed"


class AccessRevocationReasonCode(StrEnum):
    EXPIRED = "expired"
    MANAGER_REQUEST = "manager_request"
    SECURITY_RISK = "security_risk"
    ROLE_CHANGE = "role_change"
    CAMPAIGN_DECISION = "campaign_decision"


class AccessRevocationSource(StrEnum):
    USER_REQUEST = "user_request"
    MANAGER_REQUEST = "manager_request"
    SECURITY_REQUEST = "security_request"
    EXPIRATION = "expiration"
    ACCESS_REVIEW = "access_review"


class AccessReviewCampaignStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class AccessReviewItemDecision(StrEnum):
    KEEP = "keep"
    REVOKE = "revoke"
    NEEDS_INVESTIGATION = "needs_investigation"


class AccessReviewReviewerType(StrEnum):
    SERVICE_OWNER = "service_owner"
    MANAGER = "manager"


class ProvisioningType(StrEnum):
    API_MOCK = "api_mock"
    MANUAL = "manual"
    INVITE = "invite"
    HYBRID = "hybrid"
    VAULT = "vault"


class ProvisioningStatus(StrEnum):
    PENDING = "pending"
    WAITING_MANUAL = "waiting_manual"
    WAITING_INVITE = "waiting_invite"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"


class ManualTaskType(StrEnum):
    PROVISION_ACCESS = "provision_access"
    REVOKE_ACCESS = "revoke_access"
    VERIFY_INVITE = "verify_invite"
    ROTATE_SECRET = "rotate_secret"
    REVIEW_ACCESS = "review_access"


class ManualTaskStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    REJECTED = "rejected"
    ESCALATED = "escalated"
    CANCELED = "canceled"


class ManualTaskPriority(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class LifecycleType(StrEnum):
    ONBOARDING = "onboarding"
    OFFBOARDING = "offboarding"


class LifecycleStatus(StrEnum):
    OPEN = "open"
    COMPLETED = "completed"


class SecretKind(StrEnum):
    PASSWORD = "password"
    API_KEY = "api_key"
    TOKEN = "token"
    RECOVERY_CODE = "recovery_code"


class Department(Base):
    __tablename__ = "departments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")

    employees: Mapped[list[Employee]] = relationship(back_populates="department")


class Employee(Base):
    __tablename__ = "employees"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    full_name: Mapped[str] = mapped_column(String(160))
    email: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(40), default=UserRole.EMPLOYEE.value)
    status: Mapped[str] = mapped_column(String(40), default=EmployeeStatus.ACTIVE.value)
    password_hash: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    department_id: Mapped[str | None] = mapped_column(ForeignKey("departments.id"), nullable=True)
    manager_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)

    department: Mapped[Department | None] = relationship(back_populates="employees")
    manager: Mapped[Employee | None] = relationship(remote_side=[id])
    owned_services: Mapped[list[Service]] = relationship(back_populates="owner")


class AuthProvider(Base):
    __tablename__ = "auth_providers"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    key: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    provider_type: Mapped[str] = mapped_column(String(40), index=True)
    display_name: Mapped[str] = mapped_column(String(160))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    issuer_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    client_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, default=list)
    email_claim: Mapped[str] = mapped_column(String(80), default="email")
    subject_claim: Mapped[str] = mapped_column(String(80), default="sub")
    groups_claim: Mapped[str | None] = mapped_column(String(80), default="groups", nullable=True)
    role_mapping: Mapped[dict] = mapped_column(JSON, default=dict)
    enforce_role_mapping: Mapped[bool] = mapped_column(Boolean, default=False)
    allowed_domains: Mapped[list[str]] = mapped_column(JSON, default=list)
    mfa_required: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_claim: Mapped[str | None] = mapped_column(String(80), default="amr", nullable=True)
    mfa_satisfied_values: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AuthIdentity(Base):
    __tablename__ = "auth_identities"
    __table_args__ = (
        UniqueConstraint(
            "provider_id",
            "external_subject",
            name="uq_auth_identities_provider_subject",
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("auth_providers.id"), index=True)
    external_subject: Mapped[str] = mapped_column(String(240))
    external_email: Mapped[str] = mapped_column(String(240), index=True)
    claims_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    employee: Mapped[Employee] = relationship()
    provider: Mapped[AuthProvider] = relationship()


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    provider_id: Mapped[str | None] = mapped_column(ForeignKey("auth_providers.id"), nullable=True, index=True)
    auth_method: Mapped[str] = mapped_column(String(40), index=True)
    provider_key: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    mfa_required: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_status: Mapped[str] = mapped_column(String(40), default="not_required")
    external_subject: Mapped[str | None] = mapped_column(String(240), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    employee: Mapped[Employee] = relationship()
    provider: Mapped[AuthProvider | None] = relationship()


class Service(Base):
    __tablename__ = "services"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    category: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[str] = mapped_column(String(40), default=ServiceCriticality.MEDIUM.value)
    connector_type: Mapped[str] = mapped_column(String(80), default="manual")
    provisioning_type: Mapped[str] = mapped_column(String(40), default=ProvisioningType.MANUAL.value)
    provisioning_config: Mapped[dict] = mapped_column(JSON, default=dict)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=True)
    contains_secrets: Mapped[bool] = mapped_column(Boolean, default=False)
    owner_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))

    owner: Mapped[Employee] = relationship(back_populates="owned_services")
    access_levels: Mapped[list[AccessLevel]] = relationship(
        back_populates="service", cascade="all, delete-orphan"
    )


class AccessLevel(Base):
    __tablename__ = "access_levels"
    __table_args__ = (UniqueConstraint("service_id", "name"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    risk_score: Mapped[int] = mapped_column(Integer, default=1)

    service: Mapped[Service] = relationship(back_populates="access_levels")


class AccessGrant(Base):
    __tablename__ = "access_grants"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"), index=True)
    access_level_id: Mapped[str] = mapped_column(ForeignKey("access_levels.id"))
    request_id: Mapped[str | None] = mapped_column(ForeignKey("access_requests.id"), nullable=True, index=True)
    granted_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(40), default=GrantStatus.ACTIVE.value)
    reason: Mapped[str] = mapped_column(Text, default="")
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    expiration_processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    revoked_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    revocation_reason: Mapped[str] = mapped_column(
        Text,
        default="",
        server_default="",
        nullable=False,
    )

    employee: Mapped[Employee] = relationship(foreign_keys=[employee_id])
    service: Mapped[Service] = relationship()
    access_level: Mapped[AccessLevel] = relationship()
    request: Mapped[AccessRequest | None] = relationship()
    granted_by: Mapped[Employee | None] = relationship(foreign_keys=[granted_by_id])
    revoked_by: Mapped[Employee | None] = relationship(foreign_keys=[revoked_by_id])


class AccessRevocationRequest(Base):
    __tablename__ = "access_revocation_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    access_grant_id: Mapped[str] = mapped_column(ForeignKey("access_grants.id"), index=True)
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"), index=True)
    access_level_id: Mapped[str] = mapped_column(ForeignKey("access_levels.id"), index=True)
    requester_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(
        String(40),
        default=AccessRevocationRequestStatus.PENDING_APPROVAL.value,
        index=True,
    )
    source: Mapped[str] = mapped_column(String(40), index=True)
    reason_code: Mapped[str] = mapped_column(String(40), index=True)
    reason_note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    priority: Mapped[str] = mapped_column(
        String(40),
        default=ManualTaskPriority.MEDIUM.value,
        server_default=ManualTaskPriority.MEDIUM.value,
        nullable=False,
        index=True,
    )
    suppress_target_notification: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default="0",
        nullable=False,
    )
    policy_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    decision_note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    evidence_note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    external_reference: Mapped[str] = mapped_column(String(300), default="", server_default="", nullable=False)
    access_review_item_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_review_items.id"),
        nullable=True,
        index=True,
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    rejected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejected_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    canceled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    canceled_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    failed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    grant_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    access_grant: Mapped[AccessGrant] = relationship()
    employee: Mapped[Employee] = relationship(foreign_keys=[employee_id])
    service: Mapped[Service] = relationship()
    access_level: Mapped[AccessLevel] = relationship()
    requester: Mapped[Employee | None] = relationship(foreign_keys=[requester_id])
    approved_by: Mapped[Employee | None] = relationship(foreign_keys=[approved_by_id])
    rejected_by: Mapped[Employee | None] = relationship(foreign_keys=[rejected_by_id])
    canceled_by: Mapped[Employee | None] = relationship(foreign_keys=[canceled_by_id])
    completed_by: Mapped[Employee | None] = relationship(foreign_keys=[completed_by_id])
    access_review_item: Mapped[AccessReviewItem | None] = relationship()


class AccessReviewCampaign(Base):
    __tablename__ = "access_review_campaigns"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(160), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(
        String(40),
        default=AccessReviewCampaignStatus.DRAFT.value,
        index=True,
    )
    scope_json: Mapped[dict] = mapped_column("scope", JSON, default=dict)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))

    created_by: Mapped[Employee] = relationship()
    items: Mapped[list[AccessReviewItem]] = relationship(
        back_populates="campaign",
        cascade="all, delete-orphan",
        order_by="AccessReviewItem.reviewer_type",
    )

    @property
    def scope(self) -> dict:
        return self.scope_json or {}


class AccessReviewItem(Base):
    __tablename__ = "access_review_items"
    __table_args__ = (
        UniqueConstraint(
            "campaign_id",
            "grant_id",
            "reviewer_type",
            name="uq_access_review_items_campaign_grant_reviewer",
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    campaign_id: Mapped[str] = mapped_column(ForeignKey("access_review_campaigns.id"), index=True)
    grant_id: Mapped[str] = mapped_column(ForeignKey("access_grants.id"), index=True)
    reviewer_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    reviewer_type: Mapped[str] = mapped_column(String(40), index=True)
    decision: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    decision_note: Mapped[str] = mapped_column(Text, default="")
    decided_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    grant_snapshot: Mapped[dict] = mapped_column(JSON, default=dict)

    campaign: Mapped[AccessReviewCampaign] = relationship(back_populates="items")
    grant: Mapped[AccessGrant] = relationship()
    reviewer: Mapped[Employee] = relationship(foreign_keys=[reviewer_id])
    decided_by: Mapped[Employee | None] = relationship(foreign_keys=[decided_by_id])


class ApprovalPolicy(Base):
    __tablename__ = "approval_policies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[int] = mapped_column(Integer, default=0, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    effect: Mapped[str] = mapped_column(String(40), default=ApprovalPolicyEffect.REQUIRE_APPROVAL.value)
    conditions: Mapped[dict] = mapped_column(JSON, default=dict)
    approval_steps: Mapped[list[dict]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    requester_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"), index=True)
    access_level_id: Mapped[str] = mapped_column(ForeignKey("access_levels.id"))
    justification: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(40), default=RequestStatus.PENDING.value)
    decision_note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    completed_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    policy_id: Mapped[str | None] = mapped_column(ForeignKey("approval_policies.id"), nullable=True)
    policy_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    policy_effect: Mapped[str | None] = mapped_column(String(40), nullable=True)
    policy_snapshot: Mapped[dict | None] = mapped_column(JSON, default=dict, nullable=True)
    approval_decision_summary: Mapped[dict | None] = mapped_column(JSON, default=dict, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)

    requester: Mapped[Employee] = relationship(foreign_keys=[requester_id])
    employee: Mapped[Employee] = relationship(foreign_keys=[employee_id])
    service: Mapped[Service] = relationship()
    access_level: Mapped[AccessLevel] = relationship()
    decided_by: Mapped[Employee | None] = relationship(foreign_keys=[decided_by_id])
    completed_by: Mapped[Employee | None] = relationship(foreign_keys=[completed_by_id])
    policy: Mapped[ApprovalPolicy | None] = relationship()
    approval_decisions: Mapped[list[ApprovalDecision]] = relationship(
        back_populates="access_request",
        order_by="ApprovalDecision.step_index",
        cascade="all, delete-orphan",
    )
    provisioning_job: Mapped[ProvisioningJob | None] = relationship(
        back_populates="access_request",
        uselist=False,
    )


class ApprovalDecision(Base):
    __tablename__ = "approval_decisions"
    __table_args__ = (UniqueConstraint("request_id", "step_index"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    request_id: Mapped[str] = mapped_column(ForeignKey("access_requests.id"), index=True)
    step_key: Mapped[str] = mapped_column(String(80))
    step_index: Mapped[int] = mapped_column(Integer)
    decision: Mapped[str] = mapped_column(String(40))
    note: Mapped[str] = mapped_column(Text, default="")
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decision_metadata: Mapped[dict] = mapped_column(JSON, default=dict)

    access_request: Mapped[AccessRequest] = relationship(back_populates="approval_decisions")
    actor: Mapped[Employee | None] = relationship()


class ProvisioningJob(Base):
    __tablename__ = "provisioning_jobs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    request_id: Mapped[str] = mapped_column(ForeignKey("access_requests.id"), unique=True, index=True)
    provisioning_type: Mapped[str] = mapped_column(String(40))
    provisioning_config: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(40), default=ProvisioningStatus.PENDING.value)
    run_log: Mapped[list[dict]] = mapped_column(JSON, default=list)
    failure_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    canceled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    ran_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    completed_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    canceled_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)

    access_request: Mapped[AccessRequest] = relationship(back_populates="provisioning_job")
    created_by: Mapped[Employee | None] = relationship(foreign_keys=[created_by_id])
    ran_by: Mapped[Employee | None] = relationship(foreign_keys=[ran_by_id])
    completed_by: Mapped[Employee | None] = relationship(foreign_keys=[completed_by_id])
    canceled_by: Mapped[Employee | None] = relationship(foreign_keys=[canceled_by_id])


class ManualTask(Base):
    __tablename__ = "manual_tasks"
    __table_args__ = (UniqueConstraint("dedupe_key", name="uq_manual_tasks_dedupe_key"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    task_type: Mapped[str] = mapped_column(String(40), index=True)
    status: Mapped[str] = mapped_column(String(40), default=ManualTaskStatus.OPEN.value, index=True)
    priority: Mapped[str] = mapped_column(String(40), default=ManualTaskPriority.MEDIUM.value, index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    assignee_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True, index=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True, index=True)
    completed_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rejected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    canceled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_note: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    external_reference: Mapped[str] = mapped_column(String(300), default="", server_default="", nullable=False)
    escalation_reason: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    dedupe_key: Mapped[str | None] = mapped_column(String(240), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    provisioning_job_id: Mapped[str | None] = mapped_column(
        ForeignKey("provisioning_jobs.id"),
        nullable=True,
        index=True,
    )
    access_request_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_requests.id"),
        nullable=True,
        index=True,
    )
    access_grant_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_grants.id"),
        nullable=True,
        index=True,
    )
    access_review_item_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_review_items.id"),
        nullable=True,
        index=True,
    )
    lifecycle_plan_id: Mapped[str | None] = mapped_column(
        ForeignKey("lifecycle_plans.id"),
        nullable=True,
        index=True,
    )
    secret_id: Mapped[str | None] = mapped_column(
        ForeignKey("secret_records.id"),
        nullable=True,
        index=True,
    )
    access_revocation_request_id: Mapped[str | None] = mapped_column(
        ForeignKey("access_revocation_requests.id"),
        nullable=True,
        index=True,
    )

    assignee: Mapped[Employee | None] = relationship(foreign_keys=[assignee_id])
    created_by: Mapped[Employee | None] = relationship(foreign_keys=[created_by_id])
    completed_by: Mapped[Employee | None] = relationship(foreign_keys=[completed_by_id])
    provisioning_job: Mapped[ProvisioningJob | None] = relationship()
    access_request: Mapped[AccessRequest | None] = relationship()
    access_grant: Mapped[AccessGrant | None] = relationship()
    access_review_item: Mapped[AccessReviewItem | None] = relationship()
    lifecycle_plan: Mapped[LifecyclePlan | None] = relationship()
    secret: Mapped[SecretRecord | None] = relationship()
    access_revocation_request: Mapped[AccessRevocationRequest | None] = relationship()


class LifecycleTemplate(Base):
    __tablename__ = "lifecycle_templates"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(160), unique=True)
    department_name: Mapped[str] = mapped_column(String(120))
    title_pattern: Mapped[str] = mapped_column(String(160))
    access_level_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    checklist: Mapped[list[dict]] = mapped_column(JSON, default=list)


class LifecyclePlan(Base):
    __tablename__ = "lifecycle_plans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    plan_type: Mapped[str] = mapped_column(String(40))
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    created_by_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    status: Mapped[str] = mapped_column(String(40), default=LifecycleStatus.OPEN.value)
    checklist: Mapped[list[dict]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    employee: Mapped[Employee] = relationship(foreign_keys=[employee_id])
    created_by: Mapped[Employee] = relationship(foreign_keys=[created_by_id])


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    recipient_id: Mapped[str] = mapped_column(ForeignKey("employees.id"), index=True)
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(120), index=True)
    severity: Mapped[str] = mapped_column(String(40), default="info")
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text, default="")
    entity_type: Mapped[str] = mapped_column(String(80), index=True)
    entity_id: Mapped[str] = mapped_column(String(80), index=True)
    target_section: Mapped[str] = mapped_column(String(80), default="dashboard")
    action_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON, default=dict)
    dedupe_key: Mapped[str | None] = mapped_column(String(240), unique=True, nullable=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    recipient: Mapped[Employee] = relationship(foreign_keys=[recipient_id])
    actor: Mapped[Employee | None] = relationship(foreign_keys=[actor_id])
    deliveries: Mapped[list[NotificationDelivery]] = relationship(
        back_populates="notification",
        cascade="all, delete-orphan",
    )


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    notification_id: Mapped[str] = mapped_column(ForeignKey("notifications.id"), index=True)
    channel: Mapped[str] = mapped_column(String(40), index=True)
    recipient_address: Mapped[str] = mapped_column(String(240), default="")
    status: Mapped[str] = mapped_column(String(40), default="sent")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    provider_message_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    notification: Mapped[Notification] = relationship(back_populates="deliveries")


class SecretRecord(Base):
    __tablename__ = "secret_records"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"))
    owner_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    name: Mapped[str] = mapped_column(String(160))
    kind: Mapped[str] = mapped_column(String(40))
    encrypted_value: Mapped[str] = mapped_column(Text)
    masked_hint: Mapped[str] = mapped_column(String(80))
    key_version: Mapped[str] = mapped_column(String(40), default="v1")
    current_version: Mapped[int] = mapped_column(Integer, default=1)
    rotation_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotation_required_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotation_required_reason: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    force_rotation_after_reveal: Mapped[bool] = mapped_column(Boolean, default=False)
    rotation_interval_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_revealed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    service: Mapped[Service] = relationship()
    owner: Mapped[Employee] = relationship()
    versions: Mapped[list[SecretVersion]] = relationship(
        back_populates="secret",
        cascade="all, delete-orphan",
        order_by="SecretVersion.version_number",
    )


class SecretVersion(Base):
    __tablename__ = "secret_versions"
    __table_args__ = (
        UniqueConstraint("secret_id", "version_number", name="uq_secret_versions_secret_version"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    secret_id: Mapped[str] = mapped_column(ForeignKey("secret_records.id"), index=True)
    version_number: Mapped[int] = mapped_column(Integer, index=True)
    encrypted_value: Mapped[str] = mapped_column(Text)
    masked_hint: Mapped[str] = mapped_column(String(80))
    key_version: Mapped[str] = mapped_column(String(40), default="v1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True)
    rotation_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotation_reason: Mapped[str] = mapped_column(Text, default="", server_default="", nullable=False)

    secret: Mapped[SecretRecord] = relationship(back_populates="versions")
    created_by: Mapped[Employee | None] = relationship()


class SecretAccessGrant(Base):
    __tablename__ = "secret_access_grants"
    __table_args__ = (UniqueConstraint("secret_id", "employee_id"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    secret_id: Mapped[str] = mapped_column(ForeignKey("secret_records.id"))
    employee_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    access_grant_id: Mapped[str | None] = mapped_column(ForeignKey("access_grants.id"), nullable=True, index=True)
    can_reveal: Mapped[bool] = mapped_column(Boolean, default=True)
    granted_by_id: Mapped[str] = mapped_column(ForeignKey("employees.id"))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    max_reveals: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reveals_used: Mapped[int] = mapped_column(Integer, default=0)
    last_revealed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    secret: Mapped[SecretRecord] = relationship()
    employee: Mapped[Employee] = relationship(foreign_keys=[employee_id])
    access_grant: Mapped[AccessGrant | None] = relationship()
    granted_by: Mapped[Employee] = relationship(foreign_keys=[granted_by_id])


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("employees.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(120), index=True)
    category: Mapped[str] = mapped_column(String(80), default="general", index=True)
    entity_type: Mapped[str] = mapped_column(String(80))
    entity_id: Mapped[str] = mapped_column(String(80), index=True)
    summary: Mapped[str] = mapped_column(Text)
    event_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor_session_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    actor_auth_method: Mapped[str | None] = mapped_column(String(40), nullable=True)
    actor_provider_key: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    actor_mfa_status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(240), nullable=True)
    request_method: Mapped[str | None] = mapped_column(String(12), nullable=True)
    request_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(120), nullable=True)
    chain_index: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    previous_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hash_algorithm: Mapped[str] = mapped_column(String(20), default="sha256")
    integrity_version: Mapped[int] = mapped_column(Integer, default=1)

    actor: Mapped[Employee | None] = relationship()


class MockConnectorRun(Base):
    __tablename__ = "mock_connector_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    service_id: Mapped[str] = mapped_column(ForeignKey("services.id"))
    status: Mapped[str] = mapped_column(String(40), default="healthy")
    message: Mapped[str] = mapped_column(Text, default="")
    pending_actions: Mapped[list[dict]] = mapped_column(JSON, default=list)
    last_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    service: Mapped[Service] = relationship()

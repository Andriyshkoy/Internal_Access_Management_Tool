from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, selectinload

from app.access_revocation_requests import backfill_pending_revocation_requests
from app.approval_policies import (
    backfill_access_request_policies,
    ensure_seed_approval_policies,
    reject_expired_request_for_backfill,
)
from app.audit import (
    HASH_ALGORITHM,
    INTEGRITY_VERSION,
    compute_audit_event_hash,
    infer_audit_category,
)
from app.db import Base
from app.manual_tasks import backfill_manual_tasks_for_waiting_jobs
from app.models import (
    AccessRequest,
    AccessReviewCampaign,
    AccessReviewItem,
    AccessRevocationRequest,
    AccessRevocationRequestStatus,
    ApprovalDecision,
    ApprovalPolicy,
    AuditEvent,
    AuthIdentity,
    AuthProvider,
    AuthSession,
    GrantStatus,
    ManualTask,
    Notification,
    NotificationDelivery,
    ProvisioningJob,
    ProvisioningType,
    RequestStatus,
    SecretAccessGrant,
    SecretRecord,
    SecretVersion,
    Service,
)
from app.sanitization import sanitize_metadata

DEMO_PROVISIONING_DEFAULTS = {
    "Google Workspace": (ProvisioningType.API_MOCK.value, False),
    "Slack": (ProvisioningType.INVITE.value, False),
    "GitHub": (ProvisioningType.HYBRID.value, True),
    "Figma": (ProvisioningType.MANUAL.value, False),
    "Stripe": (ProvisioningType.VAULT.value, True),
}

ACTIVE_GRANT_INDEX_NAME = "uq_access_grants_active_identity"
ACTIVE_GRANT_INDEX_COLUMNS = ("employee_id", "service_id", "access_level_id")
LEGACY_ACTIVE_GRANT_INDEX_PREDICATE = "status = 'active'"
ACTIVE_GRANT_INDEX_PREDICATE = "status IN ('active', 'pending_revocation')"
ACTIVE_GRANT_INVARIANT_REMEDIATION = (
    "Resolve duplicate outstanding grants by revoking or merging extra active/pending_revocation rows so each "
    "employee_id/service_id/access_level_id combination has at most one outstanding grant, "
    "then restart the application."
)
ACTIVE_GRANT_INDEX_REMEDIATION = (
    f"Drop or recreate {ACTIVE_GRANT_INDEX_NAME} as a unique partial index on "
    "access_grants(employee_id, service_id, access_level_id) where status is active or pending_revocation, "
    "then restart the application."
)
SUPPORTED_DATABASE_DIALECTS = {"postgresql", "sqlite"}
NOTIFICATION_INDEX_DEFINITIONS = (
    ("notifications", "ix_notifications_created_at", ("created_at",), False),
    ("notifications", "ix_notifications_entity_id", ("entity_id",), False),
    ("notifications", "ix_notifications_event_type", ("event_type",), False),
    ("notifications", "ix_notifications_recipient_id", ("recipient_id",), False),
    ("notifications", "uq_notifications_dedupe_key", ("dedupe_key",), True),
    ("notification_deliveries", "ix_notification_deliveries_channel", ("channel",), False),
    ("notification_deliveries", "ix_notification_deliveries_created_at", ("created_at",), False),
    (
        "notification_deliveries",
        "ix_notification_deliveries_notification_id",
        ("notification_id",),
        False,
    ),
)
ACCESS_REVIEW_INDEX_DEFINITIONS = (
    ("access_review_campaigns", "ix_access_review_campaigns_status", ("status",), False),
    ("access_review_campaigns", "ix_access_review_campaigns_name", ("name",), False),
    ("access_review_items", "ix_access_review_items_campaign_id", ("campaign_id",), False),
    ("access_review_items", "ix_access_review_items_grant_id", ("grant_id",), False),
    ("access_review_items", "ix_access_review_items_reviewer_id", ("reviewer_id",), False),
    ("access_review_items", "ix_access_review_items_reviewer_type", ("reviewer_type",), False),
    ("access_review_items", "ix_access_review_items_decision", ("decision",), False),
    (
        "access_review_items",
        "uq_access_review_items_campaign_grant_reviewer",
        ("campaign_id", "grant_id", "reviewer_type"),
        True,
    ),
)
AUTH_INDEX_DEFINITIONS = (
    ("auth_providers", "ix_auth_providers_key", ("key",), True),
    ("auth_providers", "ix_auth_providers_provider_type", ("provider_type",), False),
    ("auth_providers", "ix_auth_providers_enabled", ("enabled",), False),
    ("auth_identities", "ix_auth_identities_employee_id", ("employee_id",), False),
    ("auth_identities", "ix_auth_identities_provider_id", ("provider_id",), False),
    ("auth_identities", "ix_auth_identities_external_email", ("external_email",), False),
    (
        "auth_identities",
        "uq_auth_identities_provider_subject",
        ("provider_id", "external_subject"),
        True,
    ),
    ("auth_sessions", "ix_auth_sessions_employee_id", ("employee_id",), False),
    ("auth_sessions", "ix_auth_sessions_provider_id", ("provider_id",), False),
    ("auth_sessions", "ix_auth_sessions_auth_method", ("auth_method",), False),
    ("auth_sessions", "ix_auth_sessions_provider_key", ("provider_key",), False),
    ("auth_sessions", "ix_auth_sessions_expires_at", ("expires_at",), False),
    ("auth_sessions", "ix_auth_sessions_revoked_at", ("revoked_at",), False),
)
AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME = "uq_audit_events_chain_index"
AUDIT_CHAIN_INDEX_COLUMNS = ("chain_index",)
AUDIT_CHAIN_INDEX_PREDICATE = "chain_index IS NOT NULL"
AUDIT_CHAIN_INDEX_REMEDIATION = (
    f"Drop or recreate {AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME} as a unique partial index on "
    "audit_events(chain_index) where chain_index is not null, then restart the application."
)
AUDIT_INDEX_DEFINITIONS = (
    ("audit_events", "ix_audit_events_actor_id", ("actor_id",), False),
    ("audit_events", "ix_audit_events_action", ("action",), False),
    ("audit_events", "ix_audit_events_category", ("category",), False),
    ("audit_events", "ix_audit_events_entity_type", ("entity_type",), False),
    ("audit_events", "ix_audit_events_entity_id", ("entity_id",), False),
    ("audit_events", "ix_audit_events_created_at", ("created_at",), False),
    ("audit_events", "ix_audit_events_actor_session_id", ("actor_session_id",), False),
    ("audit_events", "ix_audit_events_actor_provider_key", ("actor_provider_key",), False),
    ("audit_events", "ix_audit_events_correlation_id", ("correlation_id",), False),
    ("audit_events", "ix_audit_events_chain_index", ("chain_index",), False),
    ("audit_events", "ix_audit_events_event_hash", ("event_hash",), False),
)
MANUAL_TASK_INDEX_DEFINITIONS = (
    ("manual_tasks", "ix_manual_tasks_status", ("status",), False),
    ("manual_tasks", "ix_manual_tasks_task_type", ("task_type",), False),
    ("manual_tasks", "ix_manual_tasks_assignee_id", ("assignee_id",), False),
    ("manual_tasks", "ix_manual_tasks_due_at", ("due_at",), False),
    ("manual_tasks", "ix_manual_tasks_priority", ("priority",), False),
    ("manual_tasks", "ix_manual_tasks_provisioning_job_id", ("provisioning_job_id",), False),
    ("manual_tasks", "ix_manual_tasks_access_request_id", ("access_request_id",), False),
    ("manual_tasks", "ix_manual_tasks_access_grant_id", ("access_grant_id",), False),
    ("manual_tasks", "ix_manual_tasks_access_review_item_id", ("access_review_item_id",), False),
    (
        "manual_tasks",
        "ix_manual_tasks_access_revocation_request_id",
        ("access_revocation_request_id",),
        False,
    ),
    ("manual_tasks", "ix_manual_tasks_lifecycle_plan_id", ("lifecycle_plan_id",), False),
    ("manual_tasks", "ix_manual_tasks_secret_id", ("secret_id",), False),
    ("manual_tasks", "uq_manual_tasks_dedupe_key", ("dedupe_key",), True),
)
ACCESS_REVOCATION_REQUEST_INDEX_DEFINITIONS = (
    ("access_revocation_requests", "ix_arr_access_grant_id", ("access_grant_id",), False),
    ("access_revocation_requests", "ix_arr_employee_id", ("employee_id",), False),
    ("access_revocation_requests", "ix_arr_service_id", ("service_id",), False),
    ("access_revocation_requests", "ix_arr_access_level_id", ("access_level_id",), False),
    ("access_revocation_requests", "ix_arr_requester_id", ("requester_id",), False),
    ("access_revocation_requests", "ix_arr_status", ("status",), False),
    ("access_revocation_requests", "ix_arr_source", ("source",), False),
    ("access_revocation_requests", "ix_arr_reason_code", ("reason_code",), False),
    ("access_revocation_requests", "ix_arr_priority", ("priority",), False),
    ("access_revocation_requests", "ix_arr_access_review_item_id", ("access_review_item_id",), False),
    ("access_revocation_requests", "ix_arr_requested_at", ("requested_at",), False),
)
OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME = "uq_access_revocation_requests_open_grant"
OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS = ("access_grant_id",)
OPEN_ACCESS_REVOCATION_REQUEST_INDEX_PREDICATE = (
    "status IN ('pending_approval', 'pending_action')"
)
OPEN_ACCESS_REVOCATION_REQUEST_INDEX_REMEDIATION = (
    f"Drop or recreate {OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME} as a unique partial index on "
    "access_revocation_requests(access_grant_id) where status is pending_approval or pending_action, "
    "then restart the application."
)


def run_startup_migrations(
    bind: Engine,
    session_factory: Callable[[], Session],
) -> None:
    validate_supported_dialect(bind.dialect.name, "startup migrations")

    Base.metadata.create_all(bind=bind)
    ProvisioningJob.__table__.create(bind=bind, checkfirst=True)
    ApprovalPolicy.__table__.create(bind=bind, checkfirst=True)
    ApprovalDecision.__table__.create(bind=bind, checkfirst=True)
    AuthProvider.__table__.create(bind=bind, checkfirst=True)
    AuthIdentity.__table__.create(bind=bind, checkfirst=True)
    AuthSession.__table__.create(bind=bind, checkfirst=True)
    Notification.__table__.create(bind=bind, checkfirst=True)
    NotificationDelivery.__table__.create(bind=bind, checkfirst=True)
    AccessReviewCampaign.__table__.create(bind=bind, checkfirst=True)
    AccessReviewItem.__table__.create(bind=bind, checkfirst=True)
    AccessRevocationRequest.__table__.create(bind=bind, checkfirst=True)
    SecretVersion.__table__.create(bind=bind, checkfirst=True)
    ManualTask.__table__.create(bind=bind, checkfirst=True)

    with bind.begin() as connection:
        ensure_service_provisioning_columns(connection)
        ensure_access_request_policy_columns(connection)
        ensure_access_expiration_columns(connection)
        ensure_notification_tables(connection)
        ensure_access_review_tables(connection)
        ensure_access_revocation_request_tables(connection)
        ensure_auth_tables(connection)
        ensure_audit_tables(connection)
        ensure_vault_maturity_tables(connection)
        ensure_manual_task_tables(connection)
        ensure_active_grant_invariant(connection)

    with session_factory() as db:
        backfill_audit_hash_chain(db)
        ensure_seed_approval_policies(db)
        db.flush()
        backfill_service_provisioning(db)
        backfill_access_request_policies(db)
        backfill_provisioning_jobs(db)
        backfill_secret_versions(db)
        backfill_manual_tasks_for_waiting_jobs(db)
        backfill_pending_revocation_requests(db)
        db.commit()

    with bind.begin() as connection:
        ensure_audit_chain_index_unique_index(connection)


def table_exists(connection, table_name: str) -> bool:
    return inspect(connection).has_table(table_name)


def column_names(connection, table_name: str) -> set[str]:
    if not table_exists(connection, table_name):
        return set()
    return {column["name"] for column in inspect(connection).get_columns(table_name)}


def validate_supported_dialect(dialect_name: str, context: str) -> None:
    if dialect_name not in SUPPORTED_DATABASE_DIALECTS:
        raise RuntimeError(
            f"Unsupported database dialect for {context}: "
            f"{dialect_name}. Supported dialects: postgresql, sqlite."
        )


def ensure_service_provisioning_columns(connection) -> None:
    existing_columns = column_names(connection, "services")
    if not existing_columns:
        return

    missing_columns = {
        "provisioning_type": "VARCHAR(40)",
        "provisioning_config": "JSON",
        "contains_secrets": "BOOLEAN",
    }
    for column_name, ddl in missing_columns.items():
        if column_name not in existing_columns:
            connection.execute(text(f"ALTER TABLE services ADD COLUMN {column_name} {ddl}"))


def ensure_access_request_policy_columns(connection) -> None:
    existing_columns = column_names(connection, "access_requests")
    if not existing_columns:
        return

    missing_columns = {
        "policy_id": "VARCHAR(32)",
        "policy_name": "VARCHAR(160)",
        "policy_effect": "VARCHAR(40)",
        "policy_snapshot": "JSON",
        "approval_decision_summary": "JSON",
    }
    for column_name, ddl in missing_columns.items():
        if column_name not in existing_columns:
            connection.execute(text(f"ALTER TABLE access_requests ADD COLUMN {column_name} {ddl}"))


def timestamp_type(connection) -> str:
    return "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"


def boolean_false_literal(connection) -> str:
    return "FALSE" if connection.dialect.name == "postgresql" else "0"


def ensure_access_expiration_columns(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "access_requests",
        {
            "expires_at": timestamp,
        },
    )
    ensure_table_columns(
        connection,
        "access_grants",
        {
            "request_id": "VARCHAR(32)",
            "expires_at": timestamp,
            "expiration_processed_at": timestamp,
            "revoked_by_id": "VARCHAR(32)",
            "revocation_reason": "TEXT NOT NULL DEFAULT ''",
        },
    )
    ensure_access_grants_revocation_reason(connection)
    for table_name, index_name, columns in (
        ("access_requests", "ix_access_requests_expires_at", ("expires_at",)),
        ("access_grants", "ix_access_grants_request_id", ("request_id",)),
        ("access_grants", "ix_access_grants_expires_at", ("expires_at",)),
        ("access_grants", "ix_access_grants_expiration_processed_at", ("expiration_processed_at",)),
    ):
        if table_exists(connection, table_name) and set(columns).issubset(column_names(connection, table_name)):
            ensure_index(connection, table_name, index_name, columns, unique=False)


def ensure_access_grants_revocation_reason(connection) -> None:
    existing_columns = column_names(connection, "access_grants")
    if "revocation_reason" not in existing_columns:
        return

    connection.execute(
        text("UPDATE access_grants SET revocation_reason = '' WHERE revocation_reason IS NULL")
    )
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE access_grants ALTER COLUMN revocation_reason SET DEFAULT ''"))
        connection.execute(text("ALTER TABLE access_grants ALTER COLUMN revocation_reason SET NOT NULL"))


def ensure_notification_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "notifications",
        {
            "id": "VARCHAR(32)",
            "recipient_id": "VARCHAR(32)",
            "actor_id": "VARCHAR(32)",
            "event_type": "VARCHAR(120)",
            "severity": "VARCHAR(40)",
            "title": "VARCHAR(200)",
            "body": "TEXT",
            "entity_type": "VARCHAR(80)",
            "entity_id": "VARCHAR(80)",
            "target_section": "VARCHAR(80)",
            "action_url": "VARCHAR(300)",
            "metadata": "JSON",
            "dedupe_key": "VARCHAR(240)",
            "read_at": timestamp,
            "created_at": timestamp,
        },
    )
    ensure_table_columns(
        connection,
        "notification_deliveries",
        {
            "id": "VARCHAR(32)",
            "notification_id": "VARCHAR(32)",
            "channel": "VARCHAR(40)",
            "recipient_address": "VARCHAR(240)",
            "status": "VARCHAR(40)",
            "payload": "JSON",
            "provider_message_id": "VARCHAR(120)",
            "attempts": "INTEGER",
            "error": "TEXT",
            "created_at": timestamp,
            "sent_at": timestamp,
        },
    )
    for table_name, index_name, columns, unique in NOTIFICATION_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_access_review_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "access_review_campaigns",
        {
            "id": "VARCHAR(32)",
            "name": "VARCHAR(160)",
            "description": "TEXT",
            "status": "VARCHAR(40)",
            "scope": "JSON",
            "due_at": timestamp,
            "created_at": timestamp,
            "updated_at": timestamp,
            "activated_at": timestamp,
            "completed_at": timestamp,
            "cancelled_at": timestamp,
            "created_by_id": "VARCHAR(32)",
        },
    )
    ensure_table_columns(
        connection,
        "access_review_items",
        {
            "id": "VARCHAR(32)",
            "campaign_id": "VARCHAR(32)",
            "grant_id": "VARCHAR(32)",
            "reviewer_id": "VARCHAR(32)",
            "reviewer_type": "VARCHAR(40)",
            "decision": "VARCHAR(40)",
            "decision_note": "TEXT",
            "decided_by_id": "VARCHAR(32)",
            "decided_at": timestamp,
            "grant_snapshot": "JSON",
        },
    )
    for table_name, index_name, columns, unique in ACCESS_REVIEW_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_auth_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "auth_providers",
        {
            "id": "VARCHAR(32)",
            "key": "VARCHAR(80)",
            "provider_type": "VARCHAR(40)",
            "display_name": "VARCHAR(160)",
            "enabled": "BOOLEAN",
            "issuer_url": "VARCHAR(300)",
            "client_id": "VARCHAR(200)",
            "scopes": "JSON",
            "email_claim": "VARCHAR(80)",
            "subject_claim": "VARCHAR(80)",
            "groups_claim": "VARCHAR(80)",
            "role_mapping": "JSON",
            "enforce_role_mapping": "BOOLEAN",
            "allowed_domains": "JSON",
            "mfa_required": "BOOLEAN",
            "mfa_claim": "VARCHAR(80)",
            "mfa_satisfied_values": "JSON",
            "created_at": timestamp,
            "updated_at": timestamp,
        },
    )
    ensure_table_columns(
        connection,
        "auth_identities",
        {
            "id": "VARCHAR(32)",
            "employee_id": "VARCHAR(32)",
            "provider_id": "VARCHAR(32)",
            "external_subject": "VARCHAR(240)",
            "external_email": "VARCHAR(240)",
            "claims_snapshot": "JSON",
            "last_login_at": timestamp,
            "created_at": timestamp,
            "updated_at": timestamp,
        },
    )
    ensure_table_columns(
        connection,
        "auth_sessions",
        {
            "id": "VARCHAR(32)",
            "employee_id": "VARCHAR(32)",
            "provider_id": "VARCHAR(32)",
            "auth_method": "VARCHAR(40)",
            "provider_key": "VARCHAR(80)",
            "mfa_required": "BOOLEAN",
            "mfa_status": "VARCHAR(40)",
            "external_subject": "VARCHAR(240)",
            "created_at": timestamp,
            "expires_at": timestamp,
            "revoked_at": timestamp,
        },
    )
    for table_name, index_name, columns, unique in AUTH_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_audit_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "audit_events",
        {
            "id": "VARCHAR(32)",
            "actor_id": "VARCHAR(32)",
            "action": "VARCHAR(120)",
            "category": "VARCHAR(80)",
            "entity_type": "VARCHAR(80)",
            "entity_id": "VARCHAR(80)",
            "summary": "TEXT",
            "event_metadata": "JSON",
            "created_at": timestamp,
            "actor_session_id": "VARCHAR(32)",
            "actor_auth_method": "VARCHAR(40)",
            "actor_provider_key": "VARCHAR(80)",
            "actor_mfa_status": "VARCHAR(40)",
            "correlation_id": "VARCHAR(120)",
            "idempotency_key": "VARCHAR(240)",
            "request_method": "VARCHAR(12)",
            "request_path": "VARCHAR(500)",
            "client_ip": "VARCHAR(120)",
            "chain_index": "INTEGER",
            "previous_hash": "VARCHAR(64)",
            "event_hash": "VARCHAR(64)",
            "hash_algorithm": "VARCHAR(20)",
            "integrity_version": "INTEGER",
        },
    )
    for table_name, index_name, columns, unique in AUDIT_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_vault_maturity_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "secret_records",
        {
            "current_version": "INTEGER",
            "rotation_required_at": timestamp,
            "rotation_required_reason": "TEXT NOT NULL DEFAULT ''",
            "last_rotated_at": timestamp,
            "force_rotation_after_reveal": "BOOLEAN",
            "rotation_interval_days": "INTEGER",
            "last_revealed_at": timestamp,
        },
    )
    ensure_table_columns(
        connection,
        "secret_versions",
        {
            "id": "VARCHAR(32)",
            "secret_id": "VARCHAR(32)",
            "version_number": "INTEGER",
            "encrypted_value": "TEXT",
            "masked_hint": "VARCHAR(80)",
            "key_version": "VARCHAR(40)",
            "created_at": timestamp,
            "created_by_id": "VARCHAR(32)",
            "rotation_due_at": timestamp,
            "rotation_reason": "TEXT NOT NULL DEFAULT ''",
        },
    )
    ensure_table_columns(
        connection,
        "secret_access_grants",
        {
            "access_grant_id": "VARCHAR(32)",
            "expires_at": timestamp,
            "max_reveals": "INTEGER",
            "reveals_used": "INTEGER",
            "last_revealed_at": timestamp,
        },
    )
    if table_exists(connection, "secret_records"):
        connection.execute(text("UPDATE secret_records SET current_version = 1 WHERE current_version IS NULL"))
        connection.execute(
            text("UPDATE secret_records SET rotation_required_reason = '' WHERE rotation_required_reason IS NULL")
        )
        connection.execute(
            text(
                "UPDATE secret_records SET "
                f"force_rotation_after_reveal = {boolean_false_literal(connection)} "
                "WHERE force_rotation_after_reveal IS NULL"
            )
        )
    if table_exists(connection, "secret_access_grants"):
        connection.execute(text("UPDATE secret_access_grants SET reveals_used = 0 WHERE reveals_used IS NULL"))
    for table_name, index_name, columns, unique in (
        ("secret_versions", "ix_secret_versions_secret_id", ("secret_id",), False),
        ("secret_versions", "ix_secret_versions_version_number", ("version_number",), False),
        (
            "secret_versions",
            "uq_secret_versions_secret_version",
            ("secret_id", "version_number"),
            True,
        ),
        ("secret_access_grants", "ix_secret_access_grants_access_grant_id", ("access_grant_id",), False),
        ("secret_access_grants", "ix_secret_access_grants_expires_at", ("expires_at",), False),
    ):
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_manual_task_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "manual_tasks",
        {
            "id": "VARCHAR(32)",
            "task_type": "VARCHAR(40)",
            "status": "VARCHAR(40)",
            "priority": "VARCHAR(40)",
            "title": "VARCHAR(200)",
            "description": "TEXT",
            "due_at": timestamp,
            "assignee_id": "VARCHAR(32)",
            "created_by_id": "VARCHAR(32)",
            "completed_by_id": "VARCHAR(32)",
            "completed_at": timestamp,
            "rejected_at": timestamp,
            "escalated_at": timestamp,
            "canceled_at": timestamp,
            "evidence_note": "TEXT NOT NULL DEFAULT ''",
            "external_reference": "VARCHAR(300) NOT NULL DEFAULT ''",
            "escalation_reason": "TEXT NOT NULL DEFAULT ''",
            "dedupe_key": "VARCHAR(240)",
            "created_at": timestamp,
            "updated_at": timestamp,
            "provisioning_job_id": "VARCHAR(32)",
            "access_request_id": "VARCHAR(32)",
            "access_grant_id": "VARCHAR(32)",
            "access_review_item_id": "VARCHAR(32)",
            "access_revocation_request_id": "VARCHAR(32)",
            "lifecycle_plan_id": "VARCHAR(32)",
            "secret_id": "VARCHAR(32)",
        },
    )
    if table_exists(connection, "manual_tasks"):
        connection.execute(text("UPDATE manual_tasks SET status = 'open' WHERE status IS NULL"))
        connection.execute(text("UPDATE manual_tasks SET priority = 'medium' WHERE priority IS NULL"))
        connection.execute(text("UPDATE manual_tasks SET description = '' WHERE description IS NULL"))
        connection.execute(text("UPDATE manual_tasks SET evidence_note = '' WHERE evidence_note IS NULL"))
        connection.execute(text("UPDATE manual_tasks SET external_reference = '' WHERE external_reference IS NULL"))
        connection.execute(text("UPDATE manual_tasks SET escalation_reason = '' WHERE escalation_reason IS NULL"))
    for table_name, index_name, columns, unique in MANUAL_TASK_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)


def ensure_access_revocation_request_tables(connection) -> None:
    timestamp = timestamp_type(connection)
    ensure_table_columns(
        connection,
        "access_revocation_requests",
        {
            "id": "VARCHAR(32)",
            "access_grant_id": "VARCHAR(32)",
            "employee_id": "VARCHAR(32)",
            "service_id": "VARCHAR(32)",
            "access_level_id": "VARCHAR(32)",
            "requester_id": "VARCHAR(32)",
            "status": "VARCHAR(40)",
            "source": "VARCHAR(40)",
            "reason_code": "VARCHAR(40)",
            "reason_note": "TEXT NOT NULL DEFAULT ''",
            "priority": "VARCHAR(40) NOT NULL DEFAULT 'medium'",
            "suppress_target_notification": f"BOOLEAN NOT NULL DEFAULT {boolean_false_literal(connection)}",
            "policy_snapshot": "JSON",
            "decision_note": "TEXT NOT NULL DEFAULT ''",
            "evidence_note": "TEXT NOT NULL DEFAULT ''",
            "external_reference": "VARCHAR(300) NOT NULL DEFAULT ''",
            "access_review_item_id": "VARCHAR(32)",
            "requested_at": timestamp,
            "approved_at": timestamp,
            "approved_by_id": "VARCHAR(32)",
            "rejected_at": timestamp,
            "rejected_by_id": "VARCHAR(32)",
            "canceled_at": timestamp,
            "canceled_by_id": "VARCHAR(32)",
            "completed_at": timestamp,
            "completed_by_id": "VARCHAR(32)",
            "failed_at": timestamp,
            "grant_snapshot": "JSON",
            "created_at": timestamp,
            "updated_at": timestamp,
        },
    )
    if table_exists(connection, "access_revocation_requests"):
        connection.execute(
            text(
                "UPDATE access_revocation_requests "
                f"SET status = '{AccessRevocationRequestStatus.PENDING_APPROVAL.value}' "
                "WHERE status IS NULL"
            )
        )
        connection.execute(text("UPDATE access_revocation_requests SET reason_note = '' WHERE reason_note IS NULL"))
        connection.execute(text("UPDATE access_revocation_requests SET priority = 'medium' WHERE priority IS NULL"))
        connection.execute(
            text(
                "UPDATE access_revocation_requests "
                f"SET suppress_target_notification = {boolean_false_literal(connection)} "
                "WHERE suppress_target_notification IS NULL"
            )
        )
        connection.execute(text("UPDATE access_revocation_requests SET decision_note = '' WHERE decision_note IS NULL"))
        connection.execute(text("UPDATE access_revocation_requests SET evidence_note = '' WHERE evidence_note IS NULL"))
        connection.execute(
            text("UPDATE access_revocation_requests SET external_reference = '' WHERE external_reference IS NULL")
        )
    for table_name, index_name, columns, unique in ACCESS_REVOCATION_REQUEST_INDEX_DEFINITIONS:
        ensure_index(connection, table_name, index_name, columns, unique=unique)
    ensure_open_access_revocation_request_index(connection)


def ensure_open_access_revocation_request_index(connection) -> None:
    if not table_exists(connection, "access_revocation_requests"):
        return
    validate_supported_dialect(connection.dialect.name, "access revocation request open index")
    missing_columns = set(OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS + ("status",)) - column_names(
        connection,
        "access_revocation_requests",
    )
    if missing_columns:
        raise RuntimeError(
            "Cannot create open access revocation request unique index because "
            f"access_revocation_requests is missing columns: {', '.join(sorted(missing_columns))}."
        )

    named_index = get_open_access_revocation_request_index_details(connection)
    if named_index is not None:
        if open_access_revocation_request_index_is_valid(named_index):
            return
        raise RuntimeError(
            f"Existing index {OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME} on "
            f"access_revocation_requests has an incompatible shape. "
            f"{OPEN_ACCESS_REVOCATION_REQUEST_INDEX_REMEDIATION}"
        )

    if has_duplicate_open_access_revocation_requests(connection):
        raise RuntimeError(
            "Duplicate open access revocation requests exist; cannot create unique open request index. "
            f"{OPEN_ACCESS_REVOCATION_REQUEST_INDEX_REMEDIATION}"
        )

    try:
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME}
                ON access_revocation_requests (access_grant_id)
                WHERE status IN ('pending_approval', 'pending_action')
                """
            )
        )
    except DBAPIError as exc:
        raise RuntimeError(
            "Failed to create access revocation open request unique index. "
            f"{OPEN_ACCESS_REVOCATION_REQUEST_INDEX_REMEDIATION}"
        ) from exc


def get_open_access_revocation_request_index_details(connection) -> dict[str, Any] | None:
    if connection.dialect.name == "sqlite":
        indexes = connection.execute(text("PRAGMA index_list('access_revocation_requests')")).mappings().all()
        index = next(
            (item for item in indexes if item["name"] == OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME),
            None,
        )
        if index is None:
            return None
        columns = connection.execute(
            text(f"PRAGMA index_info('{OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME}')")
        ).mappings().all()
        definition = connection.execute(
            text(
                """
                SELECT sql
                FROM sqlite_master
                WHERE type = 'index' AND name = :index_name
                """
            ),
            {"index_name": OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME},
        ).scalar_one_or_none()
        return {
            "columns": tuple(column["name"] for column in columns),
            "partial": bool(index["partial"]),
            "predicate": extract_sqlite_index_predicate(definition or ""),
            "table_name": "access_revocation_requests",
            "unique": bool(index["unique"]),
        }
    if connection.dialect.name == "postgresql":
        row = connection.execute(
            text(
                """
                SELECT
                    table_class.relname AS table_name,
                    index_data.indisunique AS unique,
                    index_data.indpred IS NOT NULL AS partial,
                    pg_get_expr(index_data.indpred, index_data.indrelid) AS predicate,
                    ARRAY(
                        SELECT attribute.attname
                        FROM unnest(index_data.indkey) WITH ORDINALITY AS index_key(attnum, ordinality)
                        JOIN pg_attribute AS attribute
                            ON attribute.attrelid = table_class.oid
                            AND attribute.attnum = index_key.attnum
                        ORDER BY index_key.ordinality
                    ) AS columns
                FROM pg_class AS index_class
                JOIN pg_namespace AS index_namespace
                    ON index_namespace.oid = index_class.relnamespace
                JOIN pg_index AS index_data
                    ON index_data.indexrelid = index_class.oid
                JOIN pg_class AS table_class
                    ON table_class.oid = index_data.indrelid
                WHERE index_class.relname = :index_name
                    AND index_namespace.nspname = current_schema()
                    AND index_class.relkind IN ('i', 'I')
                """
            ),
            {"index_name": OPEN_ACCESS_REVOCATION_REQUEST_INDEX_NAME},
        ).mappings().one_or_none()
        if row is None:
            return None
        return {
            "columns": tuple(row["columns"]),
            "partial": bool(row["partial"]),
            "predicate": row["predicate"] or "",
            "table_name": row["table_name"],
            "unique": bool(row["unique"]),
        }
    raise RuntimeError(
        "Unsupported database dialect for access revocation request open index: "
        f"{connection.dialect.name}. Supported dialects: postgresql, sqlite."
    )


def open_access_revocation_request_index_is_valid(index: dict[str, Any] | None) -> bool:
    if index is None:
        return False
    return (
        index["table_name"] == "access_revocation_requests"
        and index["unique"]
        and index["partial"]
        and index["columns"] == OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS
        and predicate_matches_open_revocation_request(index["predicate"])
    )


def has_duplicate_open_access_revocation_requests(connection) -> bool:
    row = connection.execute(
        text(
            """
            SELECT access_grant_id
            FROM access_revocation_requests
            WHERE status IN ('pending_approval', 'pending_action')
            GROUP BY access_grant_id
            HAVING COUNT(*) > 1
            LIMIT 1
            """
        )
    ).first()
    return row is not None


def ensure_audit_chain_index_unique_index(connection) -> None:
    if not table_exists(connection, "audit_events"):
        return
    validate_supported_dialect(connection.dialect.name, "audit chain index")
    if "chain_index" not in column_names(connection, "audit_events"):
        raise RuntimeError(
            "Cannot create audit chain unique index because audit_events.chain_index is missing."
        )

    named_index = get_audit_chain_index_details(connection, AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME)
    if named_index is not None:
        if not audit_chain_index_is_valid(named_index):
            raise RuntimeError(
                f"Existing index {AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME} on audit_events does not enforce "
                f"the audit chain invariant. {AUDIT_CHAIN_INDEX_REMEDIATION}"
            )
        return

    if has_valid_audit_chain_index(connection):
        return

    try:
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME}
                ON audit_events (chain_index)
                WHERE chain_index IS NOT NULL
                """
            )
        )
    except DBAPIError as exc:
        raise RuntimeError(
            "Failed to create unique audit chain index. "
            "Resolve duplicate audit_events.chain_index values before restarting the application."
        ) from exc

    created_index = get_audit_chain_index_details(connection, AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME)
    if not audit_chain_index_is_valid(created_index):
        raise RuntimeError(
            f"Created index {AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME} failed verification. "
            f"{AUDIT_CHAIN_INDEX_REMEDIATION}"
        )


def has_valid_audit_chain_index(connection) -> bool:
    for index in inspect(connection).get_indexes("audit_events"):
        index_details = get_audit_chain_index_details(connection, index["name"])
        if audit_chain_index_is_valid(index_details):
            return True
    return False


def get_audit_chain_index_details(connection, index_name: str) -> dict[str, Any] | None:
    if connection.dialect.name == "sqlite":
        return get_sqlite_audit_chain_index_details(connection, index_name)
    if connection.dialect.name == "postgresql":
        return get_postgresql_audit_chain_index_details(connection, index_name)
    raise RuntimeError(
        "Unsupported database dialect for audit chain index: "
        f"{connection.dialect.name}. Supported dialects: postgresql, sqlite."
    )


def get_sqlite_audit_chain_index_details(connection, index_name: str) -> dict[str, Any] | None:
    indexes = connection.execute(text("PRAGMA index_list('audit_events')")).mappings().all()
    index = next((item for item in indexes if item["name"] == index_name), None)
    if index is None:
        return None
    columns = connection.execute(text(f"PRAGMA index_info('{index_name}')")).mappings().all()
    definition = connection.execute(
        text(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'index' AND name = :index_name
            """
        ),
        {"index_name": index_name},
    ).scalar_one_or_none()
    return {
        "columns": tuple(column["name"] for column in columns),
        "partial": bool(index["partial"]),
        "predicate": extract_sqlite_index_predicate(definition or ""),
        "table_name": "audit_events",
        "unique": bool(index["unique"]),
    }


def get_postgresql_audit_chain_index_details(connection, index_name: str) -> dict[str, Any] | None:
    row = connection.execute(
        text(
            """
            SELECT
                table_class.relname AS table_name,
                index_data.indisunique AS unique,
                index_data.indpred IS NOT NULL AS partial,
                pg_get_expr(index_data.indpred, index_data.indrelid) AS predicate,
                ARRAY(
                    SELECT attribute.attname
                    FROM unnest(index_data.indkey) WITH ORDINALITY AS index_key(attnum, ordinality)
                    JOIN pg_attribute AS attribute
                        ON attribute.attrelid = table_class.oid
                        AND attribute.attnum = index_key.attnum
                    ORDER BY index_key.ordinality
                ) AS columns
            FROM pg_class AS index_class
            JOIN pg_namespace AS index_namespace
                ON index_namespace.oid = index_class.relnamespace
            JOIN pg_index AS index_data
                ON index_data.indexrelid = index_class.oid
            JOIN pg_class AS table_class
                ON table_class.oid = index_data.indrelid
            WHERE index_class.relname = :index_name
                AND index_namespace.nspname = current_schema()
                AND index_class.relkind IN ('i', 'I')
            """
        ),
        {"index_name": index_name},
    ).mappings().one_or_none()
    if row is None:
        return None
    return {
        "columns": tuple(row["columns"]),
        "partial": bool(row["partial"]),
        "predicate": row["predicate"] or "",
        "table_name": row["table_name"],
        "unique": bool(row["unique"]),
    }


def audit_chain_index_is_valid(index: dict[str, Any] | None) -> bool:
    if index is None:
        return False
    return (
        index["table_name"] == "audit_events"
        and index["unique"]
        and index["partial"]
        and index["columns"] == AUDIT_CHAIN_INDEX_COLUMNS
        and normalize_index_predicate(index["predicate"])
        == normalize_index_predicate(AUDIT_CHAIN_INDEX_PREDICATE)
    )


def ensure_table_columns(
    connection,
    table_name: str,
    column_definitions: dict[str, str],
) -> None:
    existing_columns = column_names(connection, table_name)
    if not existing_columns:
        return
    if "id" not in existing_columns:
        raise RuntimeError(
            f"Cannot repair {table_name} table because primary key column id is missing."
        )

    for column_name, ddl in column_definitions.items():
        if column_name not in existing_columns:
            connection.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {ddl}"))


def ensure_index(
    connection,
    table_name: str,
    index_name: str,
    columns: tuple[str, ...],
    *,
    unique: bool,
) -> None:
    if not table_exists(connection, table_name):
        return
    missing_columns = set(columns) - column_names(connection, table_name)
    if missing_columns:
        raise RuntimeError(
            f"Cannot create {index_name} because {table_name} is missing columns: "
            f"{', '.join(sorted(missing_columns))}."
        )

    named_index = get_index_by_name(connection, table_name, index_name)
    if named_index is not None:
        if not index_matches(named_index, columns, unique=unique):
            raise RuntimeError(
                f"Existing index {index_name} on {table_name} has an incompatible shape."
            )
        return

    if has_equivalent_index(connection, table_name, columns, unique=unique):
        return

    unique_sql = "UNIQUE " if unique else ""
    column_sql = ", ".join(columns)
    try:
        connection.execute(
            text(f"CREATE {unique_sql}INDEX {index_name} ON {table_name} ({column_sql})")
        )
    except DBAPIError as exc:
        raise RuntimeError(
            f"Failed to create {index_name} on {table_name}. "
            "Check legacy notification data for duplicate values or invalid rows."
        ) from exc


def get_index_by_name(connection, table_name: str, index_name: str) -> dict[str, Any] | None:
    return next(
        (index for index in inspect(connection).get_indexes(table_name) if index["name"] == index_name),
        None,
    )


def has_equivalent_index(
    connection,
    table_name: str,
    columns: tuple[str, ...],
    *,
    unique: bool,
) -> bool:
    inspector = inspect(connection)
    for index in inspector.get_indexes(table_name):
        if index_matches(index, columns, unique=unique):
            return True
    if not unique:
        return False
    for constraint in inspector.get_unique_constraints(table_name):
        if tuple(constraint.get("column_names") or ()) == columns:
            return True
    return False


def index_matches(index: dict[str, Any], columns: tuple[str, ...], *, unique: bool) -> bool:
    if tuple(index.get("column_names") or ()) != columns:
        return False
    return bool(index.get("unique")) == unique


def backfill_service_provisioning(db: Session) -> None:
    services = list(db.scalars(select(Service)))
    stripe_secret = db.scalar(
        select(SecretRecord).where(SecretRecord.name == "Restricted billing API key")
    )

    for service in services:
        default_type, default_contains_secrets = DEMO_PROVISIONING_DEFAULTS.get(
            service.name,
            (ProvisioningType.MANUAL.value, False),
        )
        service.provisioning_type = service.provisioning_type or default_type
        if service.name in DEMO_PROVISIONING_DEFAULTS:
            service.provisioning_type = default_type
        if not isinstance(service.provisioning_config, dict):
            service.provisioning_config = {}
        if service.contains_secrets is None or service.name in DEMO_PROVISIONING_DEFAULTS:
            service.contains_secrets = default_contains_secrets

    stripe = next((service for service in services if service.name == "Stripe"), None)
    if stripe is not None and stripe_secret is not None:
        stripe.provisioning_config = {"secret_ids": [stripe_secret.id]}


def backfill_provisioning_jobs(db: Session) -> None:
    db.flush()
    approved_requests = list(
        db.scalars(
            select(AccessRequest)
            .where(AccessRequest.status == RequestStatus.APPROVED.value)
            .options(
                selectinload(AccessRequest.service),
                selectinload(AccessRequest.provisioning_job),
            )
        )
    )
    for access_request in approved_requests:
        if access_request.status != RequestStatus.APPROVED.value:
            continue
        if reject_expired_request_for_backfill(access_request):
            continue
        existing_job = db.scalar(
            select(ProvisioningJob).where(ProvisioningJob.request_id == access_request.id)
        )
        if existing_job is not None:
            continue
        provisioning_type = normalize_provisioning_type(access_request.service.provisioning_type)
        db.add(
            ProvisioningJob(
                request_id=access_request.id,
                provisioning_type=provisioning_type,
                provisioning_config=safe_config(access_request.service.provisioning_config),
                created_by_id=access_request.decided_by_id,
            )
        )


def backfill_secret_versions(db: Session) -> None:
    db.flush()
    records = list(db.scalars(select(SecretRecord)))
    for record in records:
        if not record.current_version:
            record.current_version = 1
        if record.rotation_required_reason is None:
            record.rotation_required_reason = ""
        if record.force_rotation_after_reveal is None:
            record.force_rotation_after_reveal = False
        if record.last_rotated_at is None:
            record.last_rotated_at = record.created_at

        version = db.scalar(
            select(SecretVersion).where(
                SecretVersion.secret_id == record.id,
                SecretVersion.version_number == 1,
            )
        )
        if version is None:
            db.add(
                SecretVersion(
                    secret_id=record.id,
                    version_number=1,
                    encrypted_value=record.encrypted_value,
                    masked_hint=record.masked_hint,
                    key_version=record.key_version or "v1",
                    created_at=record.created_at,
                    created_by_id=record.owner_id,
                    rotation_due_at=record.rotation_due_at,
                    rotation_reason="Initial version backfill",
                )
            )

    grants = list(db.scalars(select(SecretAccessGrant)))
    for grant in grants:
        if grant.reveals_used is None:
            grant.reveals_used = 0


def normalize_provisioning_type(value: str | None) -> str:
    try:
        return ProvisioningType(value or ProvisioningType.MANUAL.value).value
    except ValueError:
        return ProvisioningType.MANUAL.value


def safe_config(config: Any) -> dict[str, Any]:
    return dict(config) if isinstance(config, dict) else {}


def backfill_audit_hash_chain(db: Session) -> None:
    events = list(db.scalars(select(AuditEvent).order_by(AuditEvent.created_at, AuditEvent.id)))
    if not events:
        return

    required_fields_complete = all(
        event.chain_index is not None
        and event.event_hash
        and event.hash_algorithm == HASH_ALGORITHM
        and event.integrity_version == INTEGRITY_VERSION
        for event in events
    )
    chain_indexes = [event.chain_index for event in events if event.chain_index is not None]
    if required_fields_complete and len(chain_indexes) == len(set(chain_indexes)):
        return

    previous_hash: str | None = None
    for index, event in enumerate(events, start=1):
        event.category = event.category or infer_audit_category(event.action, event.entity_type)
        event.event_metadata = sanitize_metadata(event.event_metadata or {})
        event.chain_index = index
        event.previous_hash = previous_hash
        event.hash_algorithm = HASH_ALGORITHM
        event.integrity_version = INTEGRITY_VERSION
        event.event_hash = compute_audit_event_hash(event)
        previous_hash = event.event_hash


def ensure_active_grant_invariant(connection) -> None:
    if not table_exists(connection, "access_grants"):
        raise RuntimeError(
            "Cannot verify active grant invariant because access_grants table is missing."
        )
    validate_supported_dialect(connection.dialect.name, "active grant invariant")

    existing_index = get_active_grant_index_details(connection)
    if existing_index is not None:
        if active_grant_index_is_valid(existing_index):
            return
        if not legacy_active_grant_index_is_valid(existing_index):
            raise RuntimeError(
                f"Existing index {ACTIVE_GRANT_INDEX_NAME} does not enforce the active "
                f"grant invariant. {ACTIVE_GRANT_INDEX_REMEDIATION}"
            )

    if has_duplicate_active_grants(connection):
        raise RuntimeError(
            "Duplicate outstanding access grants exist; cannot create active grant unique index. "
            f"{ACTIVE_GRANT_INVARIANT_REMEDIATION}"
        )

    if existing_index is not None:
        drop_index(connection, ACTIVE_GRANT_INDEX_NAME)

    try:
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {ACTIVE_GRANT_INDEX_NAME}
                ON access_grants (employee_id, service_id, access_level_id)
                WHERE status IN ('active', 'pending_revocation')
                """
            )
        )
    except DBAPIError as exc:
        raise RuntimeError(
            "Failed to create active grant unique index. "
            f"{ACTIVE_GRANT_INVARIANT_REMEDIATION}"
        ) from exc

    created_index = get_active_grant_index_details(connection)
    if not active_grant_index_is_valid(created_index):
        raise RuntimeError(
            f"Created index {ACTIVE_GRANT_INDEX_NAME} failed verification. "
            f"{ACTIVE_GRANT_INDEX_REMEDIATION}"
        )


def get_active_grant_index_details(connection) -> dict[str, Any] | None:
    if connection.dialect.name == "sqlite":
        return get_sqlite_active_grant_index_details(connection)
    if connection.dialect.name == "postgresql":
        return get_postgresql_active_grant_index_details(connection)
    raise RuntimeError(
        "Unsupported database dialect for active grant invariant: "
        f"{connection.dialect.name}. Supported dialects: postgresql, sqlite."
    )


def drop_index(connection, index_name: str) -> None:
    connection.execute(text(f"DROP INDEX {index_name}"))


def get_sqlite_active_grant_index_details(connection) -> dict[str, Any] | None:
    indexes = connection.execute(text("PRAGMA index_list('access_grants')")).mappings().all()
    index = next(
        (item for item in indexes if item["name"] == ACTIVE_GRANT_INDEX_NAME),
        None,
    )
    if index is None:
        return None
    columns = connection.execute(
        text(f"PRAGMA index_info('{ACTIVE_GRANT_INDEX_NAME}')")
    ).mappings().all()
    definition = connection.execute(
        text(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'index' AND name = :index_name
            """
        ),
        {"index_name": ACTIVE_GRANT_INDEX_NAME},
    ).scalar_one_or_none()
    return {
        "columns": tuple(column["name"] for column in columns),
        "partial": bool(index["partial"]),
        "predicate": extract_sqlite_index_predicate(definition or ""),
        "table_name": "access_grants",
        "unique": bool(index["unique"]),
    }


def get_postgresql_active_grant_index_details(connection) -> dict[str, Any] | None:
    row = connection.execute(
        text(
            """
            SELECT
                table_class.relname AS table_name,
                index_data.indisunique AS unique,
                index_data.indpred IS NOT NULL AS partial,
                pg_get_expr(index_data.indpred, index_data.indrelid) AS predicate,
                ARRAY(
                    SELECT attribute.attname
                    FROM unnest(index_data.indkey) WITH ORDINALITY AS index_key(attnum, ordinality)
                    JOIN pg_attribute AS attribute
                        ON attribute.attrelid = table_class.oid
                        AND attribute.attnum = index_key.attnum
                    ORDER BY index_key.ordinality
                ) AS columns
            FROM pg_class AS index_class
            JOIN pg_namespace AS index_namespace
                ON index_namespace.oid = index_class.relnamespace
            JOIN pg_index AS index_data
                ON index_data.indexrelid = index_class.oid
            JOIN pg_class AS table_class
                ON table_class.oid = index_data.indrelid
            WHERE index_class.relname = :index_name
                AND index_namespace.nspname = current_schema()
                AND index_class.relkind IN ('i', 'I')
            """
        ),
        {"index_name": ACTIVE_GRANT_INDEX_NAME},
    ).mappings().one_or_none()
    if row is None:
        return None
    return {
        "columns": tuple(row["columns"]),
        "partial": bool(row["partial"]),
        "predicate": row["predicate"] or "",
        "table_name": row["table_name"],
        "unique": bool(row["unique"]),
    }


def active_grant_index_is_valid(index: dict[str, Any] | None) -> bool:
    if index is None:
        return False
    return (
        index["table_name"] == "access_grants"
        and index["unique"]
        and index["partial"]
        and index["columns"] == ACTIVE_GRANT_INDEX_COLUMNS
        and predicate_matches_outstanding(index["predicate"])
    )


def legacy_active_grant_index_is_valid(index: dict[str, Any] | None) -> bool:
    if index is None:
        return False
    return (
        index["table_name"] == "access_grants"
        and index["unique"]
        and index["partial"]
        and index["columns"] == ACTIVE_GRANT_INDEX_COLUMNS
        and normalize_index_predicate(index["predicate"])
        == normalize_index_predicate(LEGACY_ACTIVE_GRANT_INDEX_PREDICATE)
    )


def extract_sqlite_index_predicate(definition: str) -> str:
    match = re.search(
        r"\bWHERE\b(?P<predicate>.+)\s*$",
        definition,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if match is None:
        return ""
    return match.group("predicate")


def normalize_index_predicate(predicate: str) -> str:
    normalized = predicate.lower().replace('"', "")
    normalized = re.sub(r"::(?:text|varchar|character varying)(?:\(\d+\))?", "", normalized)
    normalized = normalized.replace("array[", "array")
    normalized = re.sub(r"\s+", "", normalized)
    return normalized.replace("(", "").replace(")", "")


_INDEX_CAST_TYPE_PATTERN = (
    r"(?:text|varchar(?:\s*\(\s*\d+\s*\))?|character\s+varying(?:\s*\(\s*\d+\s*\))?)"
)
_STATUS_COLUMN_PATTERN = rf"(?:\(*\s*status\s*\)*)(?:\s*::\s*{_INDEX_CAST_TYPE_PATTERN})?"


def normalize_predicate_sql(predicate: str) -> str:
    result: list[str] = []
    in_string = False
    index = 0
    while index < len(predicate):
        char = predicate[index]
        if char == "'":
            result.append(char)
            if in_string and index + 1 < len(predicate) and predicate[index + 1] == "'":
                result.append(predicate[index + 1])
                index += 2
                continue
            in_string = not in_string
        elif in_string:
            result.append(char)
        else:
            result.append(char.lower().replace('"', ""))
        index += 1
    return re.sub(r"\s+", " ", "".join(result)).strip()


def outer_parentheses_wrap_expression(expression: str) -> bool:
    if not expression.startswith("(") or not expression.endswith(")"):
        return False
    depth = 0
    in_string = False
    for index, char in enumerate(expression):
        if char == "'":
            if in_string and index + 1 < len(expression) and expression[index + 1] == "'":
                continue
            in_string = not in_string
        elif in_string:
            continue
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and index != len(expression) - 1:
                return False
            if depth < 0:
                return False
    return depth == 0 and not in_string


def strip_outer_parentheses(expression: str) -> str:
    stripped = expression.strip()
    while outer_parentheses_wrap_expression(stripped):
        stripped = stripped[1:-1].strip()
    return stripped


def strip_trailing_casts(expression: str) -> str:
    stripped = strip_outer_parentheses(expression)
    while True:
        match = re.fullmatch(
            rf"(?P<body>.+)\s*::\s*{_INDEX_CAST_TYPE_PATTERN}(?:\s*\[\s*\])?\s*",
            stripped,
        )
        if match is None:
            return stripped
        stripped = strip_outer_parentheses(match.group("body"))


def split_sql_list(expression: str) -> list[str] | None:
    items: list[str] = []
    start = 0
    depth = 0
    in_string = False
    index = 0
    while index < len(expression):
        char = expression[index]
        if char == "'":
            if in_string and index + 1 < len(expression) and expression[index + 1] == "'":
                index += 2
                continue
            in_string = not in_string
        elif in_string:
            pass
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return None
        elif char == "," and depth == 0:
            items.append(expression[start:index].strip())
            start = index + 1
        index += 1
    if in_string or depth != 0:
        return None
    items.append(expression[start:].strip())
    return items


def parse_status_literal(expression: str) -> str | None:
    stripped = strip_trailing_casts(expression)
    match = re.fullmatch(r"'(?P<value>(?:''|[^'])*)'", stripped)
    if match is None:
        return None
    return match.group("value").replace("''", "'")


def parse_status_values(expression: str) -> list[str] | None:
    items = split_sql_list(expression)
    if items is None or not items:
        return None
    values: list[str] = []
    for item in items:
        value = parse_status_literal(item)
        if value is None:
            return None
        values.append(value)
    return values


def status_values_match(values: list[str] | None, expected_statuses: frozenset[str]) -> bool:
    if values is None:
        return False
    return len(values) == len(expected_statuses) and set(values) == expected_statuses


def predicate_matches_status_values(predicate: str, expected_statuses: frozenset[str]) -> bool:
    expression = strip_outer_parentheses(normalize_predicate_sql(predicate))
    in_match = re.fullmatch(
        rf"(?P<column>{_STATUS_COLUMN_PATTERN})\s+in\s*\((?P<values>.+)\)",
        expression,
    )
    if in_match is not None:
        return status_values_match(parse_status_values(in_match.group("values")), expected_statuses)

    any_match = re.fullmatch(
        rf"(?P<column>{_STATUS_COLUMN_PATTERN})\s*=\s*any\s*\((?P<array>.+)\)",
        expression,
    )
    if any_match is None:
        return False

    array_expression = strip_trailing_casts(any_match.group("array"))
    array_match = re.fullmatch(r"array\s*\[(?P<values>.+)\]", array_expression)
    if array_match is None:
        return False
    return status_values_match(parse_status_values(array_match.group("values")), expected_statuses)


def predicate_matches_outstanding(predicate: str) -> bool:
    return predicate_matches_status_values(
        predicate,
        frozenset({GrantStatus.ACTIVE.value, GrantStatus.PENDING_REVOCATION.value}),
    )


def predicate_matches_open_revocation_request(predicate: str) -> bool:
    return predicate_matches_status_values(
        predicate,
        frozenset(
            {
                AccessRevocationRequestStatus.PENDING_APPROVAL.value,
                AccessRevocationRequestStatus.PENDING_ACTION.value,
            }
        ),
    )


def has_duplicate_active_grants(connection) -> bool:
    duplicate = connection.execute(
        text(
            """
            SELECT employee_id, service_id, access_level_id
            FROM access_grants
            WHERE status IN (:active_status, :pending_revocation_status)
            GROUP BY employee_id, service_id, access_level_id
            HAVING COUNT(*) > 1
            LIMIT 1
            """
        ),
        {
            "active_status": GrantStatus.ACTIVE.value,
            "pending_revocation_status": GrantStatus.PENDING_REVOCATION.value,
        },
    ).first()
    return duplicate is not None

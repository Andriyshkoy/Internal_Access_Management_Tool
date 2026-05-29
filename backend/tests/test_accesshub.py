import csv
import json
import os
import tempfile
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from uuid import uuid4

import pytest

db_path = Path(tempfile.gettempdir()) / f"accesshub-test-{uuid4().hex}.db"
os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{db_path}"
os.environ["JWT_SECRET"] = "test-secret-with-at-least-thirty-two-bytes"
os.environ["VAULT_MASTER_KEY"] = "test-vault-master-key-with-at-least-32-bytes"
os.environ["AUTO_MIGRATE"] = "true"
os.environ["SEED_DEMO_DATA"] = "true"

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, create_mock_engine, inspect, select, text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

import app.audit as audit_module  # noqa: E402
from app import access_revocation_requests as access_revocation_requests_module  # noqa: E402
from app import provisioning as provisioning_module  # noqa: E402
from app.approval_policies import backfill_access_request_policies  # noqa: E402
from app.audit import (  # noqa: E402
    AuditRequestContext,
    audit,
    reset_audit_request_context,
    set_audit_request_context,
    verify_audit_events,
)
from app.config import get_settings  # noqa: E402
from app.db import Base, SessionLocal, engine, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.migrations import (  # noqa: E402
    ACTIVE_GRANT_INDEX_COLUMNS,
    ACTIVE_GRANT_INDEX_NAME,
    AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME,
    OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS,
    active_grant_index_is_valid,
    backfill_provisioning_jobs,
    boolean_false_literal,
    ensure_audit_chain_index_unique_index,
    open_access_revocation_request_index_is_valid,
    run_startup_migrations,
)
from app.models import (  # noqa: E402
    AccessGrant,
    AccessLevel,
    AccessRequest,
    AccessReviewCampaign,
    AccessReviewCampaignStatus,
    AccessReviewItemDecision,
    AccessReviewReviewerType,
    AccessRevocationReasonCode,
    AccessRevocationRequest,
    AccessRevocationRequestStatus,
    AccessRevocationSource,
    AuditEvent,
    AuthIdentity,
    AuthProvider,
    AuthSession,
    Department,
    Employee,
    EmployeeStatus,
    GrantStatus,
    ManualTask,
    ManualTaskPriority,
    ManualTaskStatus,
    ManualTaskType,
    Notification,
    NotificationDelivery,
    ProvisioningJob,
    ProvisioningStatus,
    ProvisioningType,
    RequestStatus,
    SecretAccessGrant,
    SecretRecord,
    SecretVersion,
    Service,
    UserRole,
)
from app.routers import audit as audit_router  # noqa: E402
from app.sanitization import sanitize_metadata  # noqa: E402
from app.security import create_access_token, hash_password  # noqa: E402
from app.seed import seed_database  # noqa: E402


def auth_headers(client: TestClient, email: str = "admin@accesshub.local") -> dict[str, str]:
    response = client.post("/auth/login", json={"email": email, "password": "demo123"})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def ensure_app_started() -> None:
    run_startup_migrations(engine, SessionLocal)
    with SessionLocal() as db:
        seed_database(db)


def set_auth_mode(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    *,
    demo_password_enabled: bool = True,
    mock_oidc_enabled: bool = True,
    mfa_required: bool = False,
) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "auth_mode", mode)
    monkeypatch.setattr(settings, "auth_demo_password_enabled", demo_password_enabled)
    monkeypatch.setattr(settings, "auth_mock_oidc_enabled", mock_oidc_enabled)
    monkeypatch.setattr(settings, "auth_mfa_required", mfa_required)
    monkeypatch.setattr(settings, "auth_mock_oidc_allowed_domains", ["accesshub.local"])


def seed_employee(email: str) -> Employee:
    ensure_app_started()
    with SessionLocal() as db:
        employee = db.scalar(select(Employee).where(Employee.email == email))
        assert employee is not None
        return employee


def find_service(client: TestClient, headers: dict[str, str], name: str) -> dict:
    response = client.get("/services", headers=headers)
    assert response.status_code == 200
    return next(service for service in response.json() if service["name"] == name)


def create_test_employee(
    status: str = EmployeeStatus.ACTIVE.value,
    manager_id: str | None = None,
    department_name: str | None = None,
) -> Employee:
    ensure_app_started()
    email = f"provisioning-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        department = (
            db.scalar(select(Department).where(Department.name == department_name))
            if department_name
            else None
        )
        employee = Employee(
            full_name="Provisioning Test User",
            email=email,
            title="Temporary Tester",
            role=UserRole.EMPLOYEE.value,
            status=status,
            department_id=department.id if department else None,
            manager_id=manager_id,
            password_hash=hash_password("demo12345"),
        )
        db.add(employee)
        db.commit()
        return employee


def create_access_request_for_level(
    client: TestClient,
    headers: dict[str, str],
    employee_id: str,
    service_name: str,
    level_name: str,
    justification: str = "Provisioning engine test request.",
    expires_at: datetime | None = None,
) -> dict:
    service = find_service(client, headers, service_name)
    level = next(item for item in service["access_levels"] if item["name"] == level_name)
    payload = {
        "employee_id": employee_id,
        "service_id": service["id"],
        "access_level_id": level["id"],
        "justification": justification,
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    response = client.post(
        "/access-requests",
        headers=headers,
        json=payload,
    )
    assert response.status_code == 200
    return response.json()


def approve_access_request(client: TestClient, headers: dict[str, str], request_id: str) -> dict:
    response = client.post(
        f"/access-requests/{request_id}/approve",
        headers=headers,
        json={"note": "Approved in provisioning test"},
    )
    assert response.status_code == 200
    return response.json()


def find_job_for_request(client: TestClient, headers: dict[str, str], request_id: str) -> dict:
    response = client.get("/provisioning-jobs", headers=headers)
    assert response.status_code == 200
    return next(job for job in response.json() if job["access_request"]["id"] == request_id)


def provisioning_job_exists(request_id: str) -> bool:
    with SessionLocal() as db:
        return db.scalar(select(ProvisioningJob).where(ProvisioningJob.request_id == request_id)) is not None


def active_grant_exists(employee_id: str, service_id: str, access_level_id: str) -> bool:
    with SessionLocal() as db:
        grant = db.scalar(
            select(AccessGrant).where(
                AccessGrant.employee_id == employee_id,
                AccessGrant.service_id == service_id,
                AccessGrant.access_level_id == access_level_id,
                AccessGrant.status == GrantStatus.ACTIVE.value,
            )
        )
        return grant is not None


def auth_headers_for_employee_id(
    employee_id: str,
    role: str,
    session_factory=SessionLocal,
) -> dict[str, str]:
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    with session_factory() as db:
        auth_session = AuthSession(
            employee_id=employee_id,
            auth_method="test",
            mfa_required=False,
            mfa_status="not_required",
            expires_at=expires_at,
        )
        db.add(auth_session)
        db.flush()
        token = create_access_token(
            employee_id,
            {
                "sid": auth_session.id,
                "role": role,
                "auth_method": "test",
                "mfa_status": "not_required",
            },
            expires_at=expires_at,
        )
        db.commit()
    return {"Authorization": f"Bearer {token}"}


def auth_headers_for_employee(employee: Employee, session_factory=SessionLocal) -> dict[str, str]:
    return auth_headers_for_employee_id(employee.id, employee.role, session_factory)


def create_review_fixture() -> dict[str, Employee | Service | AccessLevel | AccessGrant]:
    ensure_app_started()
    suffix = uuid4().hex
    with SessionLocal() as db:
        manager = Employee(
            full_name="Review Manager",
            email=f"review-manager-{suffix}@accesshub.local",
            title="Engineering Manager",
            role=UserRole.MANAGER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        owner = Employee(
            full_name="Review Owner",
            email=f"review-owner-{suffix}@accesshub.local",
            title="Service Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        employee = Employee(
            full_name="Review Target",
            email=f"review-target-{suffix}@accesshub.local",
            title="Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            manager=manager,
            password_hash=hash_password("demo12345"),
        )
        service = Service(
            name=f"Review Service {suffix}",
            category="Engineering",
            description="Service used by access review tests.",
            criticality="high",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={"api_token": "must-not-leak"},
            requires_approval=True,
            contains_secrets=True,
            owner=owner,
        )
        level = AccessLevel(
            service=service,
            name="User",
            description="Standard review access.",
            risk_score=5,
        )
        grant = AccessGrant(
            employee=employee,
            service=service,
            access_level=level,
            granted_by=owner,
            reason="Access review fixture.",
        )
        db.add_all([manager, owner, employee, service, level, grant])
        db.commit()
        return {
            "manager": manager,
            "owner": owner,
            "employee": employee,
            "service": service,
            "level": level,
            "grant": grant,
        }


def create_revocation_fixture(
    provisioning_type: str = ProvisioningType.MANUAL.value,
    *,
    service_name_prefix: str = "Revocation Service",
    target_role: str = UserRole.EMPLOYEE.value,
    target_is_admin: bool = False,
) -> dict[str, Employee | Service | AccessLevel | AccessGrant]:
    ensure_app_started()
    suffix = uuid4().hex
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        manager = Employee(
            full_name="Revocation Manager",
            email=f"revocation-manager-{suffix}@accesshub.local",
            title="Manager",
            role=UserRole.MANAGER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        owner = Employee(
            full_name="Revocation Owner",
            email=f"revocation-owner-{suffix}@accesshub.local",
            title="Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        employee = (
            admin
            if target_is_admin
            else Employee(
                full_name="Revocation Target",
                email=f"revocation-target-{suffix}@accesshub.local",
                title="Engineer",
                role=target_role,
                status=EmployeeStatus.ACTIVE.value,
                manager=manager,
                password_hash=hash_password("demo12345"),
            )
        )
        service = Service(
            name=f"{service_name_prefix} {suffix}",
            category="Testing",
            description="Service used by access revocation tests.",
            criticality="high",
            connector_type="manual",
            provisioning_type=provisioning_type,
            provisioning_config={"api_token": "must-not-leak"},
            requires_approval=True,
            contains_secrets=provisioning_type == ProvisioningType.VAULT.value,
            owner=owner,
        )
        level = AccessLevel(
            service=service,
            name="User",
            description="User access.",
            risk_score=5,
        )
        grant = AccessGrant(
            employee=employee,
            service=service,
            access_level=level,
            granted_by=admin,
            reason="Revocation fixture grant.",
        )
        db.add_all([manager, owner, service, level, grant])
        if not target_is_admin:
            db.add(employee)
        db.commit()
        return {
            "admin": admin,
            "manager": manager,
            "owner": owner,
            "employee": employee,
            "service": service,
            "level": level,
            "grant": grant,
        }


def create_and_activate_review_campaign(
    client: TestClient,
    headers: dict[str, str],
    service_id: str,
    reviewer_types: list[str] | None = None,
) -> dict:
    created = client.post(
        "/access-review-campaigns",
        headers=headers,
        json={
            "name": f"Quarterly review {uuid4().hex}",
            "description": "Focused test campaign.",
            "service_ids": [service_id],
            "reviewer_types": reviewer_types or [
                AccessReviewReviewerType.SERVICE_OWNER.value,
                AccessReviewReviewerType.MANAGER.value,
            ],
        },
    )
    assert created.status_code == 200
    activated = client.post(
        f"/access-review-campaigns/{created.json()['id']}/activate",
        headers=headers,
    )
    assert activated.status_code == 200
    return activated.json()


def notifications_for(
    *,
    entity_id: str | None = None,
    event_type: str | None = None,
    recipient_id: str | None = None,
) -> list[Notification]:
    with SessionLocal() as db:
        statement = select(Notification)
        if entity_id is not None:
            statement = statement.where(Notification.entity_id == entity_id)
        if event_type is not None:
            statement = statement.where(Notification.event_type == event_type)
        if recipient_id is not None:
            statement = statement.where(Notification.recipient_id == recipient_id)
        return list(db.scalars(statement))


def notification_deliveries(notification_ids: set[str]) -> list[NotificationDelivery]:
    if not notification_ids:
        return []
    with SessionLocal() as db:
        return list(
            db.scalars(
                select(NotificationDelivery).where(
                    NotificationDelivery.notification_id.in_(notification_ids)
                )
            )
        )


def pending_revocation_risk_count(payload: dict) -> int:
    return next(
        (
            item["count"]
            for item in payload["risk_items"]
            if item["title"] == "Access pending revocation"
        ),
        0,
    )


def assert_sqlite_active_grant_index_shape(connection) -> None:
    indexes = connection.execute(text("PRAGMA index_list('access_grants')")).mappings().all()
    index = next(item for item in indexes if item["name"] == ACTIVE_GRANT_INDEX_NAME)
    assert index["unique"] == 1
    assert index["partial"] == 1

    columns = connection.execute(
        text(f"PRAGMA index_info('{ACTIVE_GRANT_INDEX_NAME}')")
    ).mappings().all()
    assert [column["name"] for column in columns] == [
        "employee_id",
        "service_id",
        "access_level_id",
    ]

    definition = connection.execute(
        text(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'index' AND name = :index_name
            """
        ),
        {"index_name": ACTIVE_GRANT_INDEX_NAME},
    ).scalar_one()
    normalized = " ".join(definition.lower().split())
    assert "where status in ('active', 'pending_revocation')" in normalized


def sqlite_index_columns(connection, index_name: str) -> list[str]:
    columns = connection.execute(text(f"PRAGMA index_info('{index_name}')")).mappings().all()
    return [column["name"] for column in columns]


def test_startup_migration_rejects_unsupported_dialect_before_create_all(
    monkeypatch: pytest.MonkeyPatch,
):
    unsupported_engine = create_mock_engine("mysql://", lambda *args, **kwargs: None)
    create_all_called = False

    def fail_create_all(*args, **kwargs):
        nonlocal create_all_called
        create_all_called = True
        raise AssertionError("create_all should not run for unsupported dialects")

    monkeypatch.setattr(Base.metadata, "create_all", fail_create_all)

    with pytest.raises(
        RuntimeError,
        match=(
            "Unsupported database dialect for startup migrations: "
            "mysql. Supported dialects: postgresql, sqlite."
        ),
    ):
        run_startup_migrations(
            unsupported_engine,
            lambda: pytest.fail("session_factory should not run for unsupported dialects"),
        )

    assert not create_all_called


def test_startup_migration_uses_postgres_boolean_literal_for_false():
    postgresql_engine = create_mock_engine("postgresql+psycopg://", lambda *args, **kwargs: None)
    sqlite_engine = create_mock_engine("sqlite://", lambda *args, **kwargs: None)

    assert boolean_false_literal(postgresql_engine) == "FALSE"
    assert boolean_false_literal(sqlite_engine) == "0"


@pytest.mark.parametrize(
    "predicate",
    [
        "status IN ('active', 'pending_revocation')",
        "(status IN ('pending_revocation', 'active'))",
        (
            "((status)::text = ANY ((ARRAY['active'::character varying, "
            "'pending_revocation'::character varying])::text[]))"
        ),
    ],
)
def test_active_grant_index_accepts_supported_partial_predicates(predicate):
    index = {
        "table_name": "access_grants",
        "unique": True,
        "partial": True,
        "columns": ACTIVE_GRANT_INDEX_COLUMNS,
        "predicate": predicate,
    }

    assert active_grant_index_is_valid(index)


@pytest.mark.parametrize(
    "predicate",
    [
        "status NOT IN ('active', 'pending_revocation')",
        "status <> 'active' AND status <> 'pending_revocation'",
        "status IN ('active', 'pending_revocation', 'revoked')",
        "status IN ('active')",
        "grant_status IN ('active', 'pending_revocation')",
    ],
)
def test_active_grant_index_rejects_incompatible_partial_predicates(predicate):
    index = {
        "table_name": "access_grants",
        "unique": True,
        "partial": True,
        "columns": ACTIVE_GRANT_INDEX_COLUMNS,
        "predicate": predicate,
    }

    assert not active_grant_index_is_valid(index)


@pytest.mark.parametrize(
    "predicate",
    [
        "status IN ('pending_approval', 'pending_action')",
        "(status IN ('pending_action', 'pending_approval'))",
        (
            "(status = ANY (ARRAY['pending_approval'::character varying, "
            "'pending_action'::character varying]::text[]))"
        ),
    ],
)
def test_open_revocation_request_index_accepts_supported_partial_predicates(predicate):
    index = {
        "table_name": "access_revocation_requests",
        "unique": True,
        "partial": True,
        "columns": OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS,
        "predicate": predicate,
    }

    assert open_access_revocation_request_index_is_valid(index)


@pytest.mark.parametrize(
    "predicate",
    [
        "status NOT IN ('pending_approval', 'pending_action')",
        "status <> 'pending_approval' AND status <> 'pending_action'",
        "status IN ('pending_approval', 'pending_action', 'completed')",
        "status IN ('pending_approval')",
        "request_status IN ('pending_approval', 'pending_action')",
    ],
)
def test_open_revocation_request_index_rejects_incompatible_partial_predicates(predicate):
    index = {
        "table_name": "access_revocation_requests",
        "unique": True,
        "partial": True,
        "columns": OPEN_ACCESS_REVOCATION_REQUEST_INDEX_COLUMNS,
        "predicate": predicate,
    }

    assert not open_access_revocation_request_index_is_valid(index)


def test_startup_migration_backfills_pending_revocation_grant_workflow(tmp_path):
    legacy_db = tmp_path / "legacy-pending-revocation.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(legacy_engine)
    with LegacySession() as db:
        owner = Employee(
            full_name="Legacy Owner",
            email="legacy-owner@example.test",
            title="Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash="hash",
        )
        employee = Employee(
            full_name="Legacy Target",
            email="legacy-target@example.test",
            title="Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash="hash",
        )
        service = Service(
            name="Legacy Manual Revocation",
            category="Legacy",
            description="Legacy service with manual revoke.",
            criticality="high",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={"api_token": "must-not-leak"},
            requires_approval=True,
            owner=owner,
        )
        level = AccessLevel(
            service=service,
            name="User",
            description="User access.",
            risk_score=5,
        )
        grant = AccessGrant(
            employee=employee,
            service=service,
            access_level=level,
            granted_by=owner,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Legacy grant.",
            revocation_reason="Expiration cleanup token=secret-value",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        db.add_all([owner, employee, service, level, grant])
        db.commit()
        grant_id = grant.id

    run_startup_migrations(legacy_engine, LegacySession)
    run_startup_migrations(legacy_engine, LegacySession)

    with LegacySession() as db:
        requests = list(
            db.scalars(
                select(AccessRevocationRequest).where(
                    AccessRevocationRequest.access_grant_id == grant_id
                )
            )
        )
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant_id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )

    assert len(requests) == 1
    request = requests[0]
    assert request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
    assert request.source == AccessRevocationSource.EXPIRATION.value
    assert request.reason_code == AccessRevocationReasonCode.EXPIRED.value
    assert request.requester_id is None
    assert len(tasks) == 1
    assert tasks[0].status == ManualTaskStatus.OPEN.value
    assert tasks[0].access_revocation_request_id == request.id
    serialized = json.dumps(
        {
            "reason_note": request.reason_note,
            "policy_snapshot": request.policy_snapshot,
            "grant_snapshot": request.grant_snapshot,
            "task_description": tasks[0].description,
        },
        default=str,
    ).lower()
    assert "must-not-leak" not in serialized
    assert "secret-value" not in serialized


def test_startup_migration_repairs_legacy_provisioning_schema(tmp_path):
    legacy_db = tmp_path / "legacy.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE services (
                    id VARCHAR(32) PRIMARY KEY,
                    name VARCHAR(160),
                    category VARCHAR(120),
                    description TEXT,
                    criticality VARCHAR(40),
                    connector_type VARCHAR(80),
                    requires_approval BOOLEAN,
                    owner_id VARCHAR(32)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO services (
                    id, name, category, description, criticality,
                    connector_type, requires_approval, owner_id
                )
                VALUES (
                    'legacy-google', 'Google Workspace', 'Identity', 'Legacy row',
                    'critical', 'mock_google', 1, 'legacy-owner'
                )
                """
            )
        )

    run_startup_migrations(legacy_engine, LegacySession)

    inspector = inspect(legacy_engine)
    service_columns = {column["name"] for column in inspector.get_columns("services")}
    request_columns = {column["name"] for column in inspector.get_columns("access_requests")}
    assert inspector.has_table("provisioning_jobs")
    assert inspector.has_table("approval_policies")
    assert inspector.has_table("approval_decisions")
    assert inspector.has_table("notifications")
    assert inspector.has_table("notification_deliveries")
    assert {"provisioning_type", "provisioning_config", "contains_secrets"}.issubset(
        service_columns
    )
    assert {
        "policy_id",
        "policy_name",
        "policy_effect",
        "policy_snapshot",
        "approval_decision_summary",
    }.issubset(request_columns)
    with legacy_engine.connect() as connection:
        service = connection.execute(
            text(
                """
                SELECT provisioning_type, provisioning_config, contains_secrets
                FROM services
                WHERE id = 'legacy-google'
                """
            )
        ).mappings().one()
        indexes = connection.execute(text("PRAGMA index_list('access_grants')")).mappings().all()
        policy_count = connection.execute(text("SELECT COUNT(*) FROM approval_policies")).scalar_one()
        assert_sqlite_active_grant_index_shape(connection)

    config = service["provisioning_config"]
    if isinstance(config, str):
        config = json.loads(config)
    assert service["provisioning_type"] == ProvisioningType.API_MOCK.value
    assert config == {}
    assert service["contains_secrets"] in (False, 0)
    assert any(index["name"] == ACTIVE_GRANT_INDEX_NAME and index["unique"] for index in indexes)
    assert policy_count >= 4


def test_startup_migration_repairs_partial_legacy_notification_tables(tmp_path):
    legacy_db = tmp_path / "legacy-partial-notifications.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE notifications (
                    id VARCHAR(32) PRIMARY KEY,
                    title VARCHAR(200)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE TABLE notification_deliveries (
                    id VARCHAR(32) PRIMARY KEY
                )
                """
            )
        )

    run_startup_migrations(legacy_engine, LegacySession)
    run_startup_migrations(legacy_engine, LegacySession)

    inspector = inspect(legacy_engine)
    notification_columns = {column["name"] for column in inspector.get_columns("notifications")}
    delivery_columns = {
        column["name"] for column in inspector.get_columns("notification_deliveries")
    }
    assert {
        "id",
        "recipient_id",
        "actor_id",
        "event_type",
        "severity",
        "title",
        "body",
        "entity_type",
        "entity_id",
        "target_section",
        "action_url",
        "metadata",
        "dedupe_key",
        "read_at",
        "created_at",
    }.issubset(notification_columns)
    assert {
        "id",
        "notification_id",
        "channel",
        "recipient_address",
        "status",
        "payload",
        "provider_message_id",
        "attempts",
        "error",
        "created_at",
        "sent_at",
    }.issubset(delivery_columns)

    with legacy_engine.connect() as connection:
        notification_indexes = connection.execute(
            text("PRAGMA index_list('notifications')")
        ).mappings().all()
        delivery_indexes = connection.execute(
            text("PRAGMA index_list('notification_deliveries')")
        ).mappings().all()
        assert {
            "ix_notifications_created_at",
            "ix_notifications_entity_id",
            "ix_notifications_event_type",
            "ix_notifications_recipient_id",
        }.issubset({index["name"] for index in notification_indexes})
        assert {
            "ix_notification_deliveries_channel",
            "ix_notification_deliveries_created_at",
            "ix_notification_deliveries_notification_id",
        }.issubset({index["name"] for index in delivery_indexes})
        assert any(
            index["unique"] == 1
            and sqlite_index_columns(connection, index["name"]) == ["dedupe_key"]
            for index in notification_indexes
        )

    with LegacySession() as db:
        employee = Employee(
            id="legacy-recipient",
            full_name="Legacy Recipient",
            email="legacy-recipient@example.test",
            title="Tester",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash="hash",
        )
        notification = Notification(
            id="legacy-notification",
            recipient_id=employee.id,
            event_type="legacy.repaired",
            severity="info",
            title="Legacy notification repaired",
            body="The legacy table has been repaired.",
            entity_type="access_request",
            entity_id="legacy-request",
            target_section="requests",
            metadata_json={"safe": True},
        )
        delivery = NotificationDelivery(
            id="legacy-delivery",
            notification_id=notification.id,
            channel="in_app",
            payload={"title": notification.title},
        )
        db.add_all([employee, notification, delivery])
        db.commit()

        stored = db.scalar(select(Notification).where(Notification.id == notification.id))
        assert stored is not None
        assert stored.metadata_json == {"safe": True}


def test_startup_migration_fails_when_notification_index_unique_flag_is_wrong(tmp_path):
    legacy_db = tmp_path / "legacy-unique-notification-recipient-index.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE notifications (
                    id VARCHAR(32) PRIMARY KEY,
                    recipient_id VARCHAR(32)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE UNIQUE INDEX ix_notifications_recipient_id
                ON notifications (recipient_id)
                """
            )
        )

    with pytest.raises(
        RuntimeError,
        match="Existing index ix_notifications_recipient_id on notifications has an incompatible shape",
    ):
        run_startup_migrations(legacy_engine, LegacySession)


def test_startup_migration_backfills_legacy_policy_metadata(tmp_path):
    legacy_db = tmp_path / "legacy-policy-backfill.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    now = datetime.now(timezone.utc)
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE employees (
                    id VARCHAR(32) PRIMARY KEY,
                    full_name VARCHAR(160),
                    email VARCHAR(200),
                    title VARCHAR(160),
                    role VARCHAR(40),
                    status VARCHAR(40),
                    password_hash VARCHAR(300),
                    created_at DATETIME,
                    department_id VARCHAR(32),
                    manager_id VARCHAR(32)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE TABLE services (
                    id VARCHAR(32) PRIMARY KEY,
                    name VARCHAR(160),
                    category VARCHAR(120),
                    description TEXT,
                    criticality VARCHAR(40),
                    connector_type VARCHAR(80),
                    requires_approval BOOLEAN,
                    owner_id VARCHAR(32)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE TABLE access_levels (
                    id VARCHAR(32) PRIMARY KEY,
                    service_id VARCHAR(32),
                    name VARCHAR(120),
                    description TEXT,
                    risk_score INTEGER
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE TABLE access_requests (
                    id VARCHAR(32) PRIMARY KEY,
                    requester_id VARCHAR(32),
                    employee_id VARCHAR(32),
                    service_id VARCHAR(32),
                    access_level_id VARCHAR(32),
                    justification TEXT,
                    status VARCHAR(40),
                    decision_note TEXT,
                    created_at DATETIME,
                    decided_at DATETIME,
                    completed_at DATETIME,
                    decided_by_id VARCHAR(32),
                    completed_by_id VARCHAR(32)
                )
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO employees (
                    id, full_name, email, title, role, status, password_hash, created_at
                )
                VALUES
                    ('legacy-owner', 'Legacy Owner', 'legacy-owner@example.test', 'Owner', 'service_owner', 'active', 'hash', :now),
                    ('legacy-user', 'Legacy User', 'legacy-user@example.test', 'User', 'employee', 'active', 'hash', :now)
                """
            ),
            {"now": now},
        )
        connection.execute(
            text(
                """
                INSERT INTO services (
                    id, name, category, description, criticality,
                    connector_type, requires_approval, owner_id
                )
                VALUES (
                    'legacy-figma', 'Legacy Figma', 'Design', 'Legacy low-risk service',
                    'medium', 'manual', 1, 'legacy-owner'
                )
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO access_levels (id, service_id, name, description, risk_score)
                VALUES ('legacy-viewer', 'legacy-figma', 'Viewer', 'Read-only design access', 2)
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO access_requests (
                    id, requester_id, employee_id, service_id, access_level_id,
                    justification, status, decision_note, created_at
                )
                VALUES (
                    'legacy-request', 'legacy-owner', 'legacy-user', 'legacy-figma',
                    'legacy-viewer', 'Legacy request needs policy metadata.',
                    'pending', '', :now
                )
                """
            ),
            {"now": now},
        )

    run_startup_migrations(legacy_engine, LegacySession)

    with legacy_engine.connect() as connection:
        row = connection.execute(
            text(
                """
                SELECT policy_id, policy_name, policy_effect, policy_snapshot, approval_decision_summary
                FROM access_requests
                WHERE id = 'legacy-request'
                """
            )
        ).mappings().one()

    snapshot = row["policy_snapshot"]
    summary = row["approval_decision_summary"]
    if isinstance(snapshot, str):
        snapshot = json.loads(snapshot)
    if isinstance(summary, str):
        summary = json.loads(summary)
    assert row["policy_id"]
    assert row["policy_name"] == "Low risk auto-approve"
    assert row["policy_effect"] == "auto_approve"
    assert snapshot["policy"]["name"] == "Low risk auto-approve"
    assert summary["effect"] == "auto_approve"


def test_startup_migration_fails_when_sqlite_index_name_has_wrong_shape(tmp_path):
    legacy_db = tmp_path / "legacy-wrong-active-grant-index.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE access_grants (
                    id VARCHAR(32) PRIMARY KEY,
                    employee_id VARCHAR(32) NOT NULL,
                    service_id VARCHAR(32) NOT NULL,
                    access_level_id VARCHAR(32) NOT NULL,
                    status VARCHAR(40) NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                f"""
                CREATE INDEX {ACTIVE_GRANT_INDEX_NAME}
                ON access_grants (employee_id)
                """
            )
        )

    with pytest.raises(
        RuntimeError,
        match=f"Existing index {ACTIVE_GRANT_INDEX_NAME} does not enforce",
    ):
        run_startup_migrations(legacy_engine, LegacySession)


def test_startup_migration_creates_correct_active_grant_index_on_clean_db(tmp_path):
    clean_db = tmp_path / "clean-active-grant-index.db"
    clean_engine = create_engine(f"sqlite+pysqlite:///{clean_db}")
    CleanSession = sessionmaker(
        bind=clean_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    run_startup_migrations(clean_engine, CleanSession)

    inspector = inspect(clean_engine)
    grant_columns = {column["name"] for column in inspector.get_columns("access_grants")}
    request_columns = {column["name"] for column in inspector.get_columns("access_requests")}
    assert {
        "request_id",
        "expires_at",
        "expiration_processed_at",
        "revoked_by_id",
        "revocation_reason",
    }.issubset(grant_columns)
    assert "expires_at" in request_columns
    with clean_engine.connect() as connection:
        assert_sqlite_active_grant_index_shape(connection)


def test_startup_migration_upgrades_legacy_active_only_grant_index(tmp_path):
    legacy_db = tmp_path / "legacy-active-only-grant-index.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE access_grants (
                    id VARCHAR(32) PRIMARY KEY,
                    employee_id VARCHAR(32) NOT NULL,
                    service_id VARCHAR(32) NOT NULL,
                    access_level_id VARCHAR(32) NOT NULL,
                    status VARCHAR(40) NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {ACTIVE_GRANT_INDEX_NAME}
                ON access_grants (employee_id, service_id, access_level_id)
                WHERE status = 'active'
                """
            )
        )

    run_startup_migrations(legacy_engine, LegacySession)

    inspector = inspect(legacy_engine)
    grant_columns = {column["name"] for column in inspector.get_columns("access_grants")}
    assert {
        "request_id",
        "expires_at",
        "expiration_processed_at",
        "revoked_by_id",
        "revocation_reason",
    }.issubset(grant_columns)
    with legacy_engine.connect() as connection:
        assert_sqlite_active_grant_index_shape(connection)


def test_startup_migration_fails_when_legacy_active_grants_have_duplicates(tmp_path):
    legacy_db = tmp_path / "legacy-duplicate-active-grants.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE access_grants (
                    id VARCHAR(32) PRIMARY KEY,
                    employee_id VARCHAR(32) NOT NULL,
                    service_id VARCHAR(32) NOT NULL,
                    access_level_id VARCHAR(32) NOT NULL,
                    status VARCHAR(40) NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO access_grants (
                    id, employee_id, service_id, access_level_id, status
                )
                VALUES (
                    :id, 'legacy-employee', 'legacy-service', 'legacy-level', 'active'
                )
                """
            ),
            [{"id": "legacy-grant-1"}, {"id": "legacy-grant-2"}],
        )

    with pytest.raises(
        RuntimeError,
        match="Duplicate outstanding access grants exist; cannot create active grant unique index",
    ):
        run_startup_migrations(legacy_engine, LegacySession)

    with legacy_engine.connect() as connection:
        indexes = connection.execute(text("PRAGMA index_list('access_grants')")).mappings().all()
    assert all(index["name"] != ACTIVE_GRANT_INDEX_NAME for index in indexes)


def test_startup_migration_preserves_legacy_index_when_pending_duplicate_blocks_upgrade(tmp_path):
    legacy_db = tmp_path / "legacy-active-pending-duplicate-grants.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE access_grants (
                    id VARCHAR(32) PRIMARY KEY,
                    employee_id VARCHAR(32) NOT NULL,
                    service_id VARCHAR(32) NOT NULL,
                    access_level_id VARCHAR(32) NOT NULL,
                    status VARCHAR(40) NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {ACTIVE_GRANT_INDEX_NAME}
                ON access_grants (employee_id, service_id, access_level_id)
                WHERE status = 'active'
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO access_grants (
                    id, employee_id, service_id, access_level_id, status
                )
                VALUES (
                    :id, 'legacy-employee', 'legacy-service', 'legacy-level', :status
                )
                """
            ),
            [
                {"id": "legacy-grant-active", "status": GrantStatus.ACTIVE.value},
                {
                    "id": "legacy-grant-pending",
                    "status": GrantStatus.PENDING_REVOCATION.value,
                },
            ],
        )

    with pytest.raises(
        RuntimeError,
        match="Duplicate outstanding access grants exist; cannot create active grant unique index",
    ):
        run_startup_migrations(legacy_engine, LegacySession)

    with legacy_engine.connect() as connection:
        index_sql = connection.execute(
            text(
                """
                SELECT sql
                FROM sqlite_master
                WHERE type = 'index' AND name = :index_name
                """
            ),
            {"index_name": ACTIVE_GRANT_INDEX_NAME},
        ).scalar_one()
    assert "WHERE status = 'active'" in index_sql


def test_dashboard_and_seed_data_are_available():
    with TestClient(app) as client:
        headers = auth_headers(client)
        response = client.get("/dashboard", headers=headers)

    assert response.status_code == 200
    payload = response.json()
    assert payload["active_employees"] >= 6
    assert payload["pending_requests"] >= 1
    assert payload["critical_services"] >= 1


def test_access_review_campaign_activation_scopes_active_grants_and_notifications():
    fixture = create_review_fixture()
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        hr_headers = auth_headers(client, "hr@accesshub.local")
        forbidden = client.post(
            "/access-review-campaigns",
            headers=hr_headers,
            json={
                "name": "HR cannot create review",
                "service_ids": [fixture["service"].id],
                "reviewer_types": [AccessReviewReviewerType.SERVICE_OWNER.value],
            },
        )
        campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            fixture["service"].id,
        )

    assert forbidden.status_code == 403
    assert campaign["status"] == AccessReviewCampaignStatus.ACTIVE.value
    assert campaign["progress"]["total_items"] == 2
    assert campaign["progress"]["unresolved_items"] == 2
    reviewer_types = {item["reviewer_type"] for item in campaign["items"]}
    assert reviewer_types == {
        AccessReviewReviewerType.SERVICE_OWNER.value,
        AccessReviewReviewerType.MANAGER.value,
    }
    snapshot = campaign["items"][0]["grant_snapshot"]
    assert snapshot["service"]["id"] == fixture["service"].id
    assert "provisioning_config" not in json.dumps(snapshot).lower()
    assert "api_token" not in json.dumps(snapshot).lower()
    notifications = notifications_for(
        entity_id=campaign["items"][0]["id"],
        event_type="access_review.assigned",
    )
    deliveries = notification_deliveries({notification.id for notification in notifications})
    serialized_notifications = json.dumps(
        {
            "notifications": [
                {
                    "metadata": notification.metadata_json,
                    "title": notification.title,
                    "body": notification.body,
                }
                for notification in notifications
            ],
            "deliveries": [delivery.payload for delivery in deliveries],
        },
        default=str,
    ).lower()
    assert notifications
    assert deliveries
    assert "provisioning_config" not in serialized_notifications
    assert "api_token" not in serialized_notifications
    assert "must-not-leak" not in serialized_notifications
    assert "vault" not in serialized_notifications
    assert "secret" not in serialized_notifications
    assert "encrypted" not in serialized_notifications
    assert "plaintext" not in serialized_notifications


def test_access_review_campaign_rejects_duplicate_reviewer_types():
    fixture = create_review_fixture()
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        response = client.post(
            "/access-review-campaigns",
            headers=admin_headers,
            json={
                "name": "Duplicate reviewer type review",
                "description": "Reviewer types should be unique.",
                "service_ids": [fixture["service"].id],
                "reviewer_types": [
                    AccessReviewReviewerType.MANAGER.value,
                    AccessReviewReviewerType.MANAGER.value,
                ],
            },
        )

    assert response.status_code == 422
    assert "reviewer_types must be unique" in json.dumps(response.json())


def test_access_review_activation_deduplicates_legacy_reviewer_types():
    fixture = create_review_fixture()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        campaign = AccessReviewCampaign(
            name=f"Legacy duplicate reviewer type review {uuid4().hex}",
            description="Legacy campaign scope with duplicate reviewer types.",
            scope_json={
                "service_ids": [fixture["service"].id],
                "reviewer_types": [
                    AccessReviewReviewerType.MANAGER.value,
                    AccessReviewReviewerType.MANAGER.value,
                ],
            },
            created_by_id=admin.id,
        )
        db.add(campaign)
        db.commit()
        campaign_id = campaign.id

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        response = client.post(
            f"/access-review-campaigns/{campaign_id}/activate",
            headers=admin_headers,
        )

    assert response.status_code == 200
    payload = response.json()
    assert payload["progress"]["total_items"] == 1
    assert [item["reviewer_type"] for item in payload["items"]] == [
        AccessReviewReviewerType.MANAGER.value
    ]


def test_access_review_scoped_visibility_and_mutation_permissions():
    fixture = create_review_fixture()
    owner = fixture["owner"]
    manager = fixture["manager"]
    employee = fixture["employee"]

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        owner_headers = auth_headers_for_employee(owner)
        manager_headers = auth_headers_for_employee(manager)
        employee_headers = auth_headers_for_employee(employee)
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            fixture["service"].id,
        )
        owner_items = client.get("/access-review-campaigns", headers=owner_headers)
        manager_items = client.get("/access-review-campaigns", headers=manager_headers)
        employee_items = client.get("/access-review-campaigns", headers=employee_headers)
        auditor_items = client.get("/access-review-campaigns", headers=auditor_headers)

        owner_item = next(
            item
            for item in campaign["items"]
            if item["reviewer_type"] == AccessReviewReviewerType.SERVICE_OWNER.value
        )
        manager_item = next(
            item
            for item in campaign["items"]
            if item["reviewer_type"] == AccessReviewReviewerType.MANAGER.value
        )
        target_mutation = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{manager_item['id']}/decision",
            headers=employee_headers,
            json={"decision": AccessReviewItemDecision.KEEP.value, "note": "Self target cannot decide."},
        )
        auditor_mutation = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{manager_item['id']}/decision",
            headers=auditor_headers,
            json={"decision": AccessReviewItemDecision.KEEP.value, "note": "Auditor is read-only."},
        )
        decided = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{owner_item['id']}/decision",
            headers=owner_headers,
            json={"decision": AccessReviewItemDecision.KEEP.value, "note": "Access is still required."},
        )
        duplicate = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{owner_item['id']}/decision",
            headers=admin_headers,
            json={"decision": AccessReviewItemDecision.REVOKE.value, "note": "Duplicate override."},
        )

    assert owner_items.status_code == 200
    assert manager_items.status_code == 200
    assert employee_items.status_code == 200
    assert auditor_items.status_code == 200
    owner_campaign = next(item for item in owner_items.json() if item["id"] == campaign["id"])
    manager_campaign = next(item for item in manager_items.json() if item["id"] == campaign["id"])
    employee_campaign = next(item for item in employee_items.json() if item["id"] == campaign["id"])
    auditor_campaign = next(item for item in auditor_items.json() if item["id"] == campaign["id"])
    assert len(owner_campaign["items"]) == 1
    assert owner_campaign["items"][0]["reviewer_type"] == AccessReviewReviewerType.SERVICE_OWNER.value
    assert len(manager_campaign["items"]) == 1
    assert manager_campaign["items"][0]["reviewer_type"] == AccessReviewReviewerType.MANAGER.value
    assert len(employee_campaign["items"]) == 2
    assert len(auditor_campaign["items"]) == 2
    assert target_mutation.status_code == 403
    assert auditor_mutation.status_code == 403
    assert decided.status_code == 200
    assert duplicate.status_code == 409


def test_access_review_self_keep_guard_blocks_assigned_reviewer():
    suffix = uuid4().hex
    with SessionLocal() as db:
        target_owner = Employee(
            full_name="Self Review Owner",
            email=f"self-review-owner-{suffix}@accesshub.local",
            title="Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        service = Service(
            name=f"Self Review Service {suffix}",
            category="Engineering",
            description="Self review service.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=target_owner,
        )
        level = AccessLevel(service=service, name="Owner", description="Owner access.", risk_score=7)
        grant = AccessGrant(
            employee=target_owner,
            service=service,
            access_level=level,
            granted_by=target_owner,
            reason="Own service access.",
        )
        db.add_all([target_owner, service, level, grant])
        db.commit()

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        owner_headers = auth_headers_for_employee(target_owner)
        campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            service.id,
            [AccessReviewReviewerType.SERVICE_OWNER.value],
        )
        response = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{campaign['items'][0]['id']}/decision",
            headers=owner_headers,
            json={"decision": AccessReviewItemDecision.KEEP.value, "note": "I still need it."},
        )

    assert response.status_code == 403
    assert response.json()["detail"] == "Cannot keep your own access grant"


def test_access_review_revoke_marks_pending_revocation_without_provisioning_job():
    fixture = create_review_fixture()
    manager = fixture["manager"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        manager_headers = auth_headers_for_employee(manager)
        campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            fixture["service"].id,
            [AccessReviewReviewerType.MANAGER.value],
        )
        item = campaign["items"][0]
        response = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{item['id']}/decision",
            headers=manager_headers,
            json={"decision": AccessReviewItemDecision.REVOKE.value, "note": "Access is no longer required."},
        )

    assert response.status_code == 200
    with SessionLocal() as db:
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.PENDING_REVOCATION.value
        assert stored_grant.revoked_at is None
        assert stored_grant.revoked_by_id is None
        assert db.scalar(select(ProvisioningJob).where(ProvisioningJob.request_id == stored_grant.request_id)) is None
        assert db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_review.revoke_requested",
                AuditEvent.entity_id == stored_grant.id,
            )
        )
        revocation_request = db.scalar(
            select(AccessRevocationRequest).where(
                AccessRevocationRequest.access_grant_id == stored_grant.id
            )
        )
        assert revocation_request is not None
        assert revocation_request.source == AccessRevocationSource.ACCESS_REVIEW.value
        assert revocation_request.reason_code == AccessRevocationReasonCode.CAMPAIGN_DECISION.value
        assert revocation_request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
    assert notifications_for(
        entity_id=grant.id,
        event_type="access_review.revoke_requested",
    )


def test_employee_creates_own_revoke_request_pending_approval_and_cannot_self_approve():
    fixture = create_revocation_fixture()
    employee = fixture["employee"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        employee_headers = auth_headers_for_employee(employee)
        created = client.post(
            "/access-revocation-requests",
            headers=employee_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "I no longer need this access.",
            },
        )
        self_approve = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=employee_headers,
            json={"note": "Self approval should fail."},
        )

    assert created.status_code == 200
    assert created.json()["status"] == AccessRevocationRequestStatus.PENDING_APPROVAL.value
    assert created.json()["source"] == AccessRevocationSource.USER_REQUEST.value
    assert self_approve.status_code == 403
    with SessionLocal() as db:
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.ACTIVE.value


def test_manager_revoke_request_owner_approval_marks_grant_pending_revocation():
    fixture = create_revocation_fixture()
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "Direct report moved teams.",
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves revocation."},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    assert approved.json()["status"] == AccessRevocationRequestStatus.PENDING_ACTION.value
    with SessionLocal() as db:
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.PENDING_REVOCATION.value
        assert "manager_request" in stored_grant.revocation_reason


@pytest.mark.parametrize(
    "provisioning_type",
    [
        ProvisioningType.MANUAL.value,
        ProvisioningType.INVITE.value,
        ProvisioningType.HYBRID.value,
    ],
)
def test_manual_revocation_approval_creates_one_revoke_task_without_duplicates(
    provisioning_type: str,
):
    fixture = create_revocation_fixture(provisioning_type)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        first = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        duplicate = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{first.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Approve once."},
        )
        after_pending_action = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )

    assert first.status_code == 200
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == first.json()["id"]
    assert approved.status_code == 200
    assert after_pending_action.status_code == 200
    assert after_pending_action.json()["id"] == first.json()["id"]
    with SessionLocal() as db:
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant.id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )
        assert len(tasks) == 1
        assert tasks[0].access_revocation_request_id == first.json()["id"]


@pytest.mark.parametrize(
    "provisioning_type",
    [
        ProvisioningType.MANUAL.value,
        ProvisioningType.INVITE.value,
        ProvisioningType.HYBRID.value,
    ],
)
def test_target_owned_manual_revocation_task_is_assigned_to_security_admin(
    provisioning_type: str,
):
    fixture = create_revocation_fixture(
        provisioning_type,
        target_role=UserRole.SERVICE_OWNER.value,
    )
    admin = fixture["admin"]
    manager = fixture["manager"]
    employee = fixture["employee"]
    service = fixture["service"]
    grant = fixture["grant"]
    with SessionLocal() as db:
        stored_service = db.get(Service, service.id)
        assert stored_service is not None
        stored_service.owner_id = employee.id
        db.commit()

    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        admin_headers = auth_headers(client)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=admin_headers,
            json={"note": "Security approves target-owned service revocation."},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    with SessionLocal() as db:
        task = db.scalar(
            select(ManualTask).where(
                ManualTask.access_revocation_request_id == created.json()["id"],
                ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
            )
        )
        assert task is not None
        assert task.assignee_id == admin.id
        assert task.assignee_id != employee.id


@pytest.mark.parametrize(
    "provisioning_type",
    [
        ProvisioningType.MANUAL.value,
        ProvisioningType.INVITE.value,
        ProvisioningType.HYBRID.value,
    ],
)
def test_pending_revocation_grant_create_returns_pending_action_with_live_manual_task(
    provisioning_type: str,
):
    fixture = create_revocation_fixture(provisioning_type)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]

    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        with SessionLocal() as db:
            stored_grant = db.get(AccessGrant, grant.id)
            assert stored_grant is not None
            stored_grant.status = GrantStatus.PENDING_REVOCATION.value
            stored_grant.revocation_reason = "Legacy pending revocation without request."
            db.commit()

        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "Recreate live workflow.",
            },
        )
        canceled = client.post(
            f"/access-revocation-requests/{created.json()['id']}/cancel",
            headers=owner_headers,
            json={"note": "Cancel should fail once action is pending."},
        )
        rejected = client.post(
            f"/access-revocation-requests/{created.json()['id']}/reject",
            headers=owner_headers,
            json={"note": "Reject should fail once action is pending."},
        )

    assert created.status_code == 200
    assert created.json()["status"] == AccessRevocationRequestStatus.PENDING_ACTION.value
    assert canceled.status_code == 409
    assert rejected.status_code == 409
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant.id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )
        assert stored_request is not None
        assert stored_request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
        assert len(tasks) == 1
        assert tasks[0].status == ManualTaskStatus.OPEN.value
        assert tasks[0].access_revocation_request_id == stored_request.id


@pytest.mark.parametrize(
    "terminal_status",
    [
        ManualTaskStatus.COMPLETED.value,
        ManualTaskStatus.REJECTED.value,
        ManualTaskStatus.CANCELED.value,
    ],
)
def test_terminal_revoke_task_dedupe_key_does_not_reuse_old_task(terminal_status: str):
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with SessionLocal() as db:
        terminal_task = ManualTask(
            task_type=ManualTaskType.REVOKE_ACCESS.value,
            status=terminal_status,
            title="Old terminal revoke task",
            description="Already terminal and must not be reused.",
            assignee_id=owner.id,
            completed_by_id=owner.id,
            access_grant_id=grant.id,
            dedupe_key=f"revoke_access:{grant.id}",
        )
        if terminal_status == ManualTaskStatus.COMPLETED.value:
            terminal_task.completed_at = datetime.now(timezone.utc)
        elif terminal_status == ManualTaskStatus.REJECTED.value:
            terminal_task.rejected_at = datetime.now(timezone.utc)
        else:
            terminal_task.canceled_at = datetime.now(timezone.utc)
        db.add(terminal_task)
        db.commit()
        terminal_task_id = terminal_task.id

    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves after old task is terminal."},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    with SessionLocal() as db:
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant.id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )
        terminal = db.get(ManualTask, terminal_task_id)
        live_tasks = [task for task in tasks if task.status == ManualTaskStatus.OPEN.value]
        assert terminal is not None
        assert terminal.status == terminal_status
        assert terminal.access_revocation_request_id is None
        assert len(tasks) == 2
        assert len(live_tasks) == 1
        assert live_tasks[0].id != terminal_task_id
        assert live_tasks[0].access_revocation_request_id == created.json()["id"]
        assert live_tasks[0].dedupe_key != terminal.dedupe_key


@pytest.mark.parametrize(
    "provisioning_type",
    [
        ProvisioningType.MANUAL.value,
        ProvisioningType.INVITE.value,
        ProvisioningType.HYBRID.value,
    ],
)
def test_suppressed_manual_revocation_does_not_notify_target_about_manual_task(
    provisioning_type: str,
):
    fixture = create_revocation_fixture(provisioning_type)
    owner = fixture["owner"]
    employee = fixture["employee"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Suppress target notification for investigation.",
                "suppress_target_notification": True,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves suppressed revocation."},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    with SessionLocal() as db:
        task = db.scalar(
            select(ManualTask).where(
                ManualTask.access_revocation_request_id == created.json()["id"],
                ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
            )
        )
        assert task is not None
        target_notifications = list(
            db.scalars(
                select(Notification).where(
                    Notification.recipient_id == employee.id,
                    Notification.entity_id == task.id,
                    Notification.event_type.like("manual_task.%"),
                )
            )
        )
        assert target_notifications == []


def test_duplicate_create_does_not_downgrade_suppressed_pending_action_revocation():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    admin = fixture["admin"]
    manager = fixture["manager"]
    owner = fixture["owner"]
    employee = fixture["employee"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Suppress target notification for investigation.",
                "suppress_target_notification": True,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves suppressed revocation."},
        )
        duplicate = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "Routine manager cleanup.",
            },
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == created.json()["id"]
    assert duplicate.json()["source"] == AccessRevocationSource.SECURITY_REQUEST.value
    assert duplicate.json()["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
    assert duplicate.json()["reason_note"] == "Suppress target notification for investigation."
    assert duplicate.json()["suppress_target_notification"] is True
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        assert stored_request is not None
        assert stored_request.source == AccessRevocationSource.SECURITY_REQUEST.value
        assert stored_request.reason_code == AccessRevocationReasonCode.SECURITY_RISK.value
        assert stored_request.reason_note == "Suppress target notification for investigation."
        assert stored_request.decision_note == "Owner approves suppressed revocation."
        assert stored_request.requester_id == admin.id
        assert stored_request.suppress_target_notification is True
        assert stored_request.priority == ManualTaskPriority.CRITICAL.value
        assert stored_request.policy_snapshot["actor_role"] == UserRole.SECURITY_ADMIN.value
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant.id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )
        assert len(tasks) == 1
        assert tasks[0].access_revocation_request_id == stored_request.id
        target_notifications = list(
            db.scalars(
                select(Notification).where(
                    Notification.recipient_id == employee.id,
                    Notification.entity_id.in_({stored_request.id, tasks[0].id}),
                )
            )
        )
        assert target_notifications == []


def test_pending_revocation_duplicate_promotes_without_overwriting_suppressed_request():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    admin = fixture["admin"]
    manager = fixture["manager"]
    employee = fixture["employee"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        manager_headers = auth_headers_for_employee(manager)
        created = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Suppressed stale workflow.",
                "suppress_target_notification": True,
            },
        )
        with SessionLocal() as db:
            stored_grant = db.get(AccessGrant, grant.id)
            assert stored_grant is not None
            stored_grant.status = GrantStatus.PENDING_REVOCATION.value
            stored_grant.revocation_reason = "Legacy pending revocation after request creation."
            db.commit()

        duplicate = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "Attempt to replace stale request.",
            },
        )

    assert created.status_code == 200
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == created.json()["id"]
    assert duplicate.json()["status"] == AccessRevocationRequestStatus.PENDING_ACTION.value
    assert duplicate.json()["source"] == AccessRevocationSource.SECURITY_REQUEST.value
    assert duplicate.json()["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
    assert duplicate.json()["reason_note"] == "Suppressed stale workflow."
    assert duplicate.json()["suppress_target_notification"] is True
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        assert stored_request is not None
        assert stored_request.requester_id == admin.id
        assert stored_request.source == AccessRevocationSource.SECURITY_REQUEST.value
        assert stored_request.reason_code == AccessRevocationReasonCode.SECURITY_RISK.value
        assert stored_request.suppress_target_notification is True
        assert stored_request.priority == ManualTaskPriority.CRITICAL.value
        assert stored_request.policy_snapshot["actor_role"] == UserRole.SECURITY_ADMIN.value
        task = db.scalar(
            select(ManualTask).where(
                ManualTask.access_revocation_request_id == stored_request.id,
                ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
            )
        )
        assert task is not None
        target_notifications = list(
            db.scalars(
                select(Notification).where(
                    Notification.recipient_id == employee.id,
                    Notification.entity_id.in_({stored_request.id, task.id}),
                )
            )
        )
        assert target_notifications == []


def test_duplicate_emergency_create_completes_suppressed_request_without_overwrite():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    admin = fixture["admin"]
    owner = fixture["owner"]
    employee = fixture["employee"]
    grant = fixture["grant"]
    with SessionLocal() as db:
        duplicate_admin = Employee(
            full_name="Duplicate Emergency Admin",
            email=f"duplicate-emergency-admin-{uuid4().hex}@accesshub.local",
            title="Security Admin",
            role=UserRole.SECURITY_ADMIN.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(duplicate_admin)
        db.commit()

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        owner_headers = auth_headers_for_employee(owner)
        duplicate_admin_headers = auth_headers_for_employee(duplicate_admin)
        created = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Suppress target notification for investigation.",
                "suppress_target_notification": True,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves suppressed revocation."},
        )
        duplicate = client.post(
            "/access-revocation-requests",
            headers=duplicate_admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
                "reason_note": "Emergency duplicate must not replace stored metadata.",
                "emergency": True,
            },
        )
    with SessionLocal() as db:
        stored_duplicate_admin = db.get(Employee, duplicate_admin.id)
        assert stored_duplicate_admin is not None
        stored_duplicate_admin.status = EmployeeStatus.TERMINATED.value
        db.commit()

    assert created.status_code == 200
    assert approved.status_code == 200
    assert duplicate.status_code == 200
    assert duplicate.json()["id"] == created.json()["id"]
    assert duplicate.json()["status"] == AccessRevocationRequestStatus.COMPLETED.value
    assert duplicate.json()["source"] == AccessRevocationSource.SECURITY_REQUEST.value
    assert duplicate.json()["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
    assert duplicate.json()["reason_note"] == "Suppress target notification for investigation."
    assert duplicate.json()["suppress_target_notification"] is True
    assert duplicate.json()["policy_snapshot"]["emergency"] is False
    assert duplicate.json()["requester"]["id"] == admin.id
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_request is not None
        assert stored_grant is not None
        assert stored_request.status == AccessRevocationRequestStatus.COMPLETED.value
        assert stored_request.requester_id == admin.id
        assert stored_request.requester_id != duplicate_admin.id
        assert stored_request.source == AccessRevocationSource.SECURITY_REQUEST.value
        assert stored_request.reason_code == AccessRevocationReasonCode.SECURITY_RISK.value
        assert stored_request.reason_note == "Suppress target notification for investigation."
        assert stored_request.suppress_target_notification is True
        assert stored_request.priority == ManualTaskPriority.CRITICAL.value
        assert stored_request.policy_snapshot["emergency"] is False
        assert stored_request.policy_snapshot["actor_role"] == UserRole.SECURITY_ADMIN.value
        assert stored_grant.status == GrantStatus.REVOKED.value
        task = db.scalar(
            select(ManualTask).where(
                ManualTask.access_revocation_request_id == stored_request.id,
                ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
            )
        )
        assert task is not None
        assert task.status == ManualTaskStatus.CANCELED.value
        revoke_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.revoked",
                AuditEvent.entity_id == grant.id,
            )
        )
        assert revoke_event is not None
        assert revoke_event.event_metadata["revocation_request_id"] == stored_request.id
        assert revoke_event.event_metadata["source"] == AccessRevocationSource.SECURITY_REQUEST.value
        assert revoke_event.event_metadata["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
        assert revoke_event.event_metadata["suppress_target_notification"] is True
        target_notifications = list(
            db.scalars(
                select(Notification).where(
                    Notification.recipient_id == employee.id,
                    Notification.entity_id.in_({stored_request.id, stored_grant.id, task.id}),
                )
            )
        )
        assert target_notifications == []


def test_pending_action_revocation_cannot_be_canceled_or_rejected_and_task_stays_live():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves."},
        )
        task = next(
            item
            for item in client.get("/manual-tasks?type=revoke_access", headers=owner_headers).json()
            if item["access_grant_id"] == grant.id
        )
        canceled = client.post(
            f"/access-revocation-requests/{created.json()['id']}/cancel",
            headers=owner_headers,
            json={"note": "Cancel after approval should fail."},
        )
        rejected = client.post(
            f"/access-revocation-requests/{created.json()['id']}/reject",
            headers=owner_headers,
            json={"note": "Reject after approval should fail."},
        )
        task_rejected = client.post(
            f"/manual-tasks/{task['id']}/reject",
            headers=owner_headers,
            json={"evidence_note": "Cannot remove access."},
        )
        task_canceled = client.post(
            f"/manual-tasks/{task['id']}/cancel",
            headers=owner_headers,
            json={"evidence_note": "Canceling task should fail."},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    assert canceled.status_code == 409
    assert rejected.status_code == 409
    assert task_rejected.status_code == 409
    assert task_canceled.status_code == 409
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        stored_task = db.get(ManualTask, task["id"])
        assert stored_request is not None
        assert stored_grant is not None
        assert stored_task is not None
        assert stored_request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
        assert stored_grant.status == GrantStatus.PENDING_REVOCATION.value
        assert stored_task.status == ManualTaskStatus.OPEN.value


def test_revocation_target_service_owner_cannot_cancel_own_pending_request():
    fixture = create_revocation_fixture(
        ProvisioningType.MANUAL.value,
        target_role=UserRole.SERVICE_OWNER.value,
    )
    manager = fixture["manager"]
    employee = fixture["employee"]
    service = fixture["service"]
    grant = fixture["grant"]
    with SessionLocal() as db:
        stored_service = db.get(Service, service.id)
        assert stored_service is not None
        stored_service.owner_id = employee.id
        db.commit()

    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        target_headers = auth_headers_for_employee(employee)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        canceled = client.post(
            f"/access-revocation-requests/{created.json()['id']}/cancel",
            headers=target_headers,
            json={"note": "Target owner should not cancel own revoke."},
        )

    assert created.status_code == 200
    assert canceled.status_code == 403
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_request is not None
        assert stored_grant is not None
        assert stored_request.status == AccessRevocationRequestStatus.PENDING_APPROVAL.value
        assert stored_grant.status == GrantStatus.ACTIVE.value


def test_revocation_execute_rejects_whitespace_evidence_note():
    fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves."},
        )
        executed = client.post(
            f"/access-revocation-requests/{created.json()['id']}/execute",
            headers=owner_headers,
            json={"evidence_note": "   "},
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    assert executed.status_code == 422
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_request is not None
        assert stored_grant is not None
        assert stored_request.status == AccessRevocationRequestStatus.PENDING_ACTION.value
        assert stored_grant.status == GrantStatus.PENDING_REVOCATION.value


def test_open_revocation_request_insert_conflict_reloads_existing_request():
    fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    grant_id = fixture["grant"].id
    manager_id = fixture["manager"].id
    with SessionLocal() as db:
        grant = db.get(AccessGrant, grant_id)
        assert grant is not None
        existing = AccessRevocationRequest(
            id=uuid4().hex,
            access_grant_id=grant.id,
            employee_id=grant.employee_id,
            service_id=grant.service_id,
            access_level_id=grant.access_level_id,
            requester_id=manager_id,
            status=AccessRevocationRequestStatus.PENDING_APPROVAL.value,
            source=AccessRevocationSource.MANAGER_REQUEST.value,
            reason_code=AccessRevocationReasonCode.MANAGER_REQUEST.value,
            reason_note="Original open request.",
            policy_snapshot={},
            grant_snapshot={},
        )
        db.add(existing)
        db.commit()
        existing_id = existing.id

    with SessionLocal() as db:
        grant = db.get(AccessGrant, grant_id)
        assert grant is not None
        duplicate = AccessRevocationRequest(
            id=uuid4().hex,
            access_grant_id=grant.id,
            employee_id=grant.employee_id,
            service_id=grant.service_id,
            access_level_id=grant.access_level_id,
            requester_id=manager_id,
            status=AccessRevocationRequestStatus.PENDING_APPROVAL.value,
            source=AccessRevocationSource.MANAGER_REQUEST.value,
            reason_code=AccessRevocationReasonCode.MANAGER_REQUEST.value,
            reason_note="Concurrent duplicate request.",
            policy_snapshot={},
            grant_snapshot={},
        )

        request, inserted = access_revocation_requests_module.add_open_request_or_reload(db, duplicate)

        assert not inserted
        assert request.id == existing_id
        requests = list(
            db.scalars(
                select(AccessRevocationRequest).where(
                    AccessRevocationRequest.access_grant_id == grant_id,
                    AccessRevocationRequest.status.in_(
                        {
                            AccessRevocationRequestStatus.PENDING_APPROVAL.value,
                            AccessRevocationRequestStatus.PENDING_ACTION.value,
                        }
                    ),
                )
            )
        )
        assert [request.id for request in requests] == [existing_id]


def test_completing_revoke_manual_task_finalizes_grant_and_request_with_evidence():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves."},
        )
        tasks = client.get("/manual-tasks?type=revoke_access", headers=owner_headers)
        task = next(item for item in tasks.json() if item["access_grant_id"] == grant.id)
        completed = client.post(
            f"/manual-tasks/{task['id']}/complete",
            headers=owner_headers,
            json={
                "evidence_note": "Removed account from SaaS admin console.",
                "external_reference": "ticket-123",
            },
        )

    assert approved.status_code == 200
    assert completed.status_code == 200
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        stored_task = db.get(ManualTask, task["id"])
        assert stored_request is not None
        assert stored_grant is not None
        assert stored_task is not None
        assert stored_request.status == AccessRevocationRequestStatus.COMPLETED.value
        assert stored_request.evidence_note == "Removed account from SaaS admin console."
        assert stored_request.external_reference == "ticket-123"
        assert stored_grant.status == GrantStatus.REVOKED.value
        assert stored_task.status == ManualTaskStatus.COMPLETED.value
        assert stored_task.evidence_note == "Removed account from SaaS admin console."


@pytest.mark.parametrize(
    "provisioning_type",
    [ProvisioningType.API_MOCK.value, ProvisioningType.VAULT.value],
)
def test_api_mock_and_vault_revocation_requires_execute_and_finalizes(
    provisioning_type: str,
):
    fixture = create_revocation_fixture(provisioning_type)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves."},
        )
        tasks = client.get("/manual-tasks?type=revoke_access", headers=owner_headers)
        executed = client.post(
            f"/access-revocation-requests/{created.json()['id']}/execute",
            headers=owner_headers,
            json={
                "evidence_note": "API mock revoke succeeded.",
                "external_reference": "api-run-1",
            },
        )

    assert approved.status_code == 200
    assert approved.json()["status"] == AccessRevocationRequestStatus.PENDING_ACTION.value
    assert all(item["access_grant_id"] != grant.id for item in tasks.json())
    assert executed.status_code == 200
    assert executed.json()["status"] == AccessRevocationRequestStatus.COMPLETED.value
    with SessionLocal() as db:
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.REVOKED.value


def test_failed_revocation_execute_persists_failed_request_state():
    fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves."},
        )
        with SessionLocal() as db:
            stored_grant = db.get(AccessGrant, grant.id)
            assert stored_grant is not None
            stored_grant.status = GrantStatus.REVOKED.value
            stored_grant.revoked_at = datetime.now(timezone.utc)
            stored_grant.revoked_by_id = owner.id
            db.commit()
        executed = client.post(
            f"/access-revocation-requests/{created.json()['id']}/execute",
            headers=owner_headers,
            json={
                "evidence_note": "API revoke attempted after direct revocation.",
                "external_reference": "api-run-failed",
            },
        )

    assert created.status_code == 200
    assert approved.status_code == 200
    assert executed.status_code == 409
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        assert stored_request is not None
        assert stored_request.status == AccessRevocationRequestStatus.FAILED.value
        assert stored_request.failed_at is not None
        assert stored_request.evidence_note == "API revoke attempted after direct revocation."
        failure_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.entity_id == stored_request.id,
                AuditEvent.action == "access_revocation_request.failed",
            )
        )
        failure_notification = db.scalar(
            select(Notification).where(
                Notification.entity_id == stored_request.id,
                Notification.event_type == "access_revocation_request.failed",
            )
        )
        assert failure_event is not None
        assert failure_notification is not None


def test_revocation_audit_and_notifications_include_metadata_without_provisioning_config():
    fixture = create_revocation_fixture(ProvisioningType.VAULT.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Suspicious usage.",
            },
        )
        client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves risky revoke."},
        )
        executed = client.post(
            f"/access-revocation-requests/{created.json()['id']}/execute",
            headers=owner_headers,
            json={
                "evidence_note": "Vault revoke mock completed.",
                "external_reference": "vault-run-7",
            },
        )

    assert created.status_code == 200
    assert executed.status_code == 200
    with SessionLocal() as db:
        grant_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.revoked",
                AuditEvent.entity_id == grant.id,
            )
        )
        request_events = list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.entity_id == created.json()["id"],
                    AuditEvent.action.like("access_revocation_request.%"),
                )
            )
        )
        notifications = list(
            db.scalars(
                select(Notification).where(Notification.entity_id == created.json()["id"])
            )
        )
        assert grant_event is not None
        assert grant_event.event_metadata["revocation_request_id"] == created.json()["id"]
        assert grant_event.event_metadata["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
        assert grant_event.event_metadata["source"] == AccessRevocationSource.MANAGER_REQUEST.value
        assert request_events
        assert notifications
        serialized = json.dumps(
            {
                "request_events": [
                    {"action": event.action, "metadata": event.event_metadata}
                    for event in request_events
                ],
                "notifications": [
                    {"event_type": item.event_type, "metadata": item.metadata_json}
                    for item in notifications
                ],
            },
            default=str,
        ).lower()
        assert created.json()["id"] in serialized
        assert AccessRevocationReasonCode.SECURITY_RISK.value in serialized
        assert AccessRevocationSource.MANAGER_REQUEST.value in serialized
        assert "provisioning_config" not in serialized
        assert "api_token" not in serialized
        assert "must-not-leak" not in serialized


def test_security_admin_emergency_revocation_completes_and_can_suppress_target_notification():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    grant = fixture["grant"]
    employee = fixture["employee"]
    own_fixture = create_revocation_fixture(
        ProvisioningType.MANUAL.value,
        service_name_prefix="Own Emergency Revocation Service",
        target_is_admin=True,
    )
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        emergency = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Compromised account signal.",
                "suppress_target_notification": True,
                "emergency": True,
            },
        )
        own_emergency = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": own_fixture["grant"].id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
                "reason_note": "Break-glass own grant cleanup.",
                "emergency": True,
            },
        )

    assert emergency.status_code == 200
    assert emergency.json()["status"] == AccessRevocationRequestStatus.COMPLETED.value
    assert emergency.json()["suppress_target_notification"] is True
    assert own_emergency.status_code == 200
    assert own_emergency.json()["status"] == AccessRevocationRequestStatus.COMPLETED.value
    with SessionLocal() as db:
        stored_grant = db.get(AccessGrant, grant.id)
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.REVOKED.value
        target_notifications = list(
            db.scalars(
                select(Notification).where(
                    Notification.recipient_id == employee.id,
                    Notification.entity_id.in_({emergency.json()["id"], grant.id}),
                )
            )
        )
        assert target_notifications == []
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.revoked",
                AuditEvent.entity_id == grant.id,
            )
        )
        assert event is not None
        assert event.event_metadata["revocation_request_id"] == emergency.json()["id"]
        assert event.event_metadata["reason_code"] == AccessRevocationReasonCode.SECURITY_RISK.value
        assert event.event_metadata["source"] == AccessRevocationSource.SECURITY_REQUEST.value
        assert event.event_metadata["suppress_target_notification"] is True


def test_access_review_complete_cancel_and_terminal_decision_guards():
    complete_fixture = create_review_fixture()
    cancel_fixture = create_review_fixture()
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        complete_campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            complete_fixture["service"].id,
            [AccessReviewReviewerType.MANAGER.value],
        )
        complete_before_decision = client.post(
            f"/access-review-campaigns/{complete_campaign['id']}/complete",
            headers=admin_headers,
        )
        complete_item = complete_campaign["items"][0]
        decided = client.post(
            f"/access-review-campaigns/{complete_campaign['id']}/items/{complete_item['id']}/decision",
            headers=admin_headers,
            json={
                "decision": AccessReviewItemDecision.NEEDS_INVESTIGATION.value,
                "note": "Needs a follow-up owner check.",
            },
        )
        completed = client.post(
            f"/access-review-campaigns/{complete_campaign['id']}/complete",
            headers=admin_headers,
        )
        completed_decision = client.post(
            f"/access-review-campaigns/{complete_campaign['id']}/items/{complete_item['id']}/decision",
            headers=admin_headers,
            json={"decision": AccessReviewItemDecision.REVOKE.value, "note": "Too late."},
        )

        cancel_campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            cancel_fixture["service"].id,
            [AccessReviewReviewerType.MANAGER.value],
        )
        cancelled = client.post(
            f"/access-review-campaigns/{cancel_campaign['id']}/cancel",
            headers=admin_headers,
        )
        cancelled_decision = client.post(
            f"/access-review-campaigns/{cancel_campaign['id']}/items/{cancel_campaign['items'][0]['id']}/decision",
            headers=admin_headers,
            json={"decision": AccessReviewItemDecision.KEEP.value, "note": "Too late."},
        )

    assert complete_before_decision.status_code == 409
    assert decided.status_code == 200
    assert decided.json()["progress"]["needs_investigation_items"] == 1
    assert completed.status_code == 200
    assert completed.json()["status"] == AccessReviewCampaignStatus.COMPLETED.value
    assert completed_decision.status_code == 409
    assert completed_decision.json()["detail"] == "Campaign is not active"
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == AccessReviewCampaignStatus.CANCELLED.value
    assert cancelled_decision.status_code == 409
    assert cancelled_decision.json()["detail"] == "Campaign is not active"


def test_access_review_dashboard_counters_are_scoped():
    fixture = create_review_fixture()
    manager = fixture["manager"]
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        manager_headers = auth_headers_for_employee(manager)
        campaign = create_and_activate_review_campaign(
            client,
            admin_headers,
            fixture["service"].id,
            [AccessReviewReviewerType.MANAGER.value],
        )
        manager_dashboard = client.get("/dashboard", headers=manager_headers)
        decided = client.post(
            f"/access-review-campaigns/{campaign['id']}/items/{campaign['items'][0]['id']}/decision",
            headers=manager_headers,
            json={
                "decision": AccessReviewItemDecision.NEEDS_INVESTIGATION.value,
                "note": "Review needs security follow-up.",
            },
        )
        manager_dashboard_after = client.get("/dashboard", headers=manager_headers)
        client.post(f"/access-review-campaigns/{campaign['id']}/cancel", headers=admin_headers)

    assert manager_dashboard.status_code == 200
    assert manager_dashboard.json()["active_review_campaigns"] >= 1
    assert manager_dashboard.json()["pending_review_items"] >= 1
    assert decided.status_code == 200
    assert manager_dashboard_after.status_code == 200
    assert manager_dashboard_after.json()["review_items_needing_investigation"] >= 1


def test_dashboard_pending_revocations_use_access_grant_visibility_scope():
    suffix = uuid4().hex
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        employee = Employee(
            full_name="Dashboard Employee",
            email=f"dashboard-employee-{suffix}@accesshub.local",
            title="Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        manager = Employee(
            full_name="Dashboard Manager",
            email=f"dashboard-manager-{suffix}@accesshub.local",
            title="Manager",
            role=UserRole.MANAGER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        manager_report = Employee(
            full_name="Dashboard Manager Report",
            email=f"dashboard-report-{suffix}@accesshub.local",
            title="Analyst",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            manager=manager,
            password_hash=hash_password("demo12345"),
        )
        owner = Employee(
            full_name="Dashboard Service Owner",
            email=f"dashboard-owner-{suffix}@accesshub.local",
            title="Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        outsider_owner = Employee(
            full_name="Dashboard Outsider Owner",
            email=f"dashboard-outsider-owner-{suffix}@accesshub.local",
            title="Owner",
            role=UserRole.SERVICE_OWNER.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        outsider_employee = Employee(
            full_name="Dashboard Outsider Employee",
            email=f"dashboard-outsider-{suffix}@accesshub.local",
            title="Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        employee_service = Service(
            name=f"Dashboard Employee Service {suffix}",
            category="Testing",
            description="Pending revocation scope fixture.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=outsider_owner,
        )
        manager_service = Service(
            name=f"Dashboard Manager Service {suffix}",
            category="Testing",
            description="Pending revocation scope fixture.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=outsider_owner,
        )
        owner_service = Service(
            name=f"Dashboard Owner Service {suffix}",
            category="Testing",
            description="Pending revocation scope fixture.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=owner,
        )
        hidden_service = Service(
            name=f"Dashboard Hidden Service {suffix}",
            category="Testing",
            description="Pending revocation scope fixture.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=outsider_owner,
        )
        employee_level = AccessLevel(
            service=employee_service,
            name="Employee Visible",
            description="Visible to employee by target.",
            risk_score=4,
        )
        manager_level = AccessLevel(
            service=manager_service,
            name="Manager Visible",
            description="Visible to manager by report.",
            risk_score=4,
        )
        owner_level = AccessLevel(
            service=owner_service,
            name="Owner Visible",
            description="Visible to owner by service.",
            risk_score=4,
        )
        hidden_level = AccessLevel(
            service=hidden_service,
            name="Hidden",
            description="Hidden from scoped non-admin users.",
            risk_score=4,
        )
        db.add_all(
            [
                employee,
                manager,
                manager_report,
                owner,
                outsider_owner,
                outsider_employee,
                employee_service,
                manager_service,
                owner_service,
                hidden_service,
                employee_level,
                manager_level,
                owner_level,
                hidden_level,
            ]
        )
        db.commit()
        fixture_ids = {
            "admin": admin.id,
            "employee": employee.id,
            "manager_report": manager_report.id,
            "outsider_employee": outsider_employee.id,
            "employee_service": employee_service.id,
            "manager_service": manager_service.id,
            "owner_service": owner_service.id,
            "hidden_service": hidden_service.id,
            "employee_level": employee_level.id,
            "manager_level": manager_level.id,
            "owner_level": owner_level.id,
            "hidden_level": hidden_level.id,
        }

    with TestClient(app) as client:
        headers_by_role = {
            "employee": auth_headers_for_employee(employee),
            "manager": auth_headers_for_employee(manager),
            "service_owner": auth_headers_for_employee(owner),
        }
        baseline = {
            role: client.get("/dashboard", headers=headers).json()
            for role, headers in headers_by_role.items()
        }

        with SessionLocal() as db:
            db.add(
                AccessGrant(
                    employee_id=fixture_ids["outsider_employee"],
                    service_id=fixture_ids["hidden_service"],
                    access_level_id=fixture_ids["hidden_level"],
                    granted_by_id=fixture_ids["admin"],
                    status=GrantStatus.PENDING_REVOCATION.value,
                    reason="Hidden pending revocation dashboard grant.",
                )
            )
            db.commit()

        after_hidden = {
            role: client.get("/dashboard", headers=headers).json()
            for role, headers in headers_by_role.items()
        }

        with SessionLocal() as db:
            db.add_all(
                [
                    AccessGrant(
                        employee_id=fixture_ids["employee"],
                        service_id=fixture_ids["employee_service"],
                        access_level_id=fixture_ids["employee_level"],
                        granted_by_id=fixture_ids["admin"],
                        status=GrantStatus.PENDING_REVOCATION.value,
                        reason="Employee-visible pending revocation dashboard grant.",
                    ),
                    AccessGrant(
                        employee_id=fixture_ids["manager_report"],
                        service_id=fixture_ids["manager_service"],
                        access_level_id=fixture_ids["manager_level"],
                        granted_by_id=fixture_ids["admin"],
                        status=GrantStatus.PENDING_REVOCATION.value,
                        reason="Manager-visible pending revocation dashboard grant.",
                    ),
                    AccessGrant(
                        employee_id=fixture_ids["outsider_employee"],
                        service_id=fixture_ids["owner_service"],
                        access_level_id=fixture_ids["owner_level"],
                        granted_by_id=fixture_ids["admin"],
                        status=GrantStatus.PENDING_REVOCATION.value,
                        reason="Owner-visible pending revocation dashboard grant.",
                    ),
                ]
            )
            db.commit()

        after_visible = {
            role: client.get("/dashboard", headers=headers).json()
            for role, headers in headers_by_role.items()
        }

    for role in headers_by_role:
        assert after_hidden[role]["pending_revocations"] == baseline[role]["pending_revocations"]
        assert pending_revocation_risk_count(after_hidden[role]) == pending_revocation_risk_count(
            baseline[role]
        )
        assert after_visible[role]["pending_revocations"] == baseline[role]["pending_revocations"] + 1
        assert pending_revocation_risk_count(after_visible[role]) == pending_revocation_risk_count(
            baseline[role]
        ) + 1


def test_dashboard_revocation_request_counts_are_scoped_like_grants():
    visible_fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    hidden_fixture = create_revocation_fixture(
        ProvisioningType.API_MOCK.value,
        service_name_prefix="Hidden Revocation Dashboard Service",
    )
    manager = visible_fixture["manager"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        admin_headers = auth_headers(client)
        baseline = client.get("/dashboard", headers=manager_headers).json()
        visible = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": visible_fixture["grant"].id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        hidden = client.post(
            "/access-revocation-requests",
            headers=admin_headers,
            json={
                "grant_id": hidden_fixture["grant"].id,
                "reason_code": AccessRevocationReasonCode.SECURITY_RISK.value,
            },
        )
        after_create = client.get("/dashboard", headers=manager_headers).json()
        owner_headers = auth_headers_for_employee(visible_fixture["owner"])
        approved = client.post(
            f"/access-revocation-requests/{visible.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Approve visible request."},
        )
        after_approve = client.get("/dashboard", headers=manager_headers).json()

    assert visible.status_code == 200
    assert hidden.status_code == 200
    assert approved.status_code == 200
    assert after_create["open_revocation_requests"] == baseline["open_revocation_requests"] + 1
    assert (
        after_create["revocation_requests_pending_approval"]
        == baseline["revocation_requests_pending_approval"] + 1
    )
    assert after_approve["open_revocation_requests"] == baseline["open_revocation_requests"] + 1
    assert (
        after_approve["revocation_requests_pending_action"]
        == baseline["revocation_requests_pending_action"] + 1
    )
    assert any(
        item["title"] == "Revocation requests pending action"
        for item in after_approve["risk_items"]
    )


def test_access_grants_normalizes_legacy_null_revocation_reason(tmp_path):
    legacy_db = tmp_path / "legacy-null-revocation-reason.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=legacy_engine)
    with legacy_engine.begin() as connection:
        connection.execute(text("DROP TABLE access_grants"))
        connection.execute(
            text(
                """
                CREATE TABLE access_grants (
                    id VARCHAR(32) PRIMARY KEY,
                    employee_id VARCHAR(32) NOT NULL,
                    service_id VARCHAR(32) NOT NULL,
                    access_level_id VARCHAR(32) NOT NULL,
                    request_id VARCHAR(32),
                    granted_by_id VARCHAR(32),
                    status VARCHAR(40) NOT NULL,
                    reason TEXT NOT NULL,
                    granted_at DATETIME NOT NULL,
                    revoked_at DATETIME,
                    expires_at DATETIME,
                    expiration_processed_at DATETIME,
                    revoked_by_id VARCHAR(32),
                    revocation_reason TEXT
                )
                """
            )
        )
    with LegacySession() as db:
        admin = Employee(
            id="legacy-admin",
            full_name="Legacy Admin",
            email="legacy-admin@accesshub.local",
            title="Security Admin",
            role=UserRole.SECURITY_ADMIN.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        service = Service(
            id="legacy-service",
            name="Legacy Service",
            category="Engineering",
            description="Legacy service.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=False,
            owner=admin,
        )
        level = AccessLevel(
            id="legacy-level",
            service=service,
            name="User",
            description="Legacy user access.",
            risk_score=1,
        )
        db.add_all([admin, service, level])
        db.commit()
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                INSERT INTO access_grants (
                    id, employee_id, service_id, access_level_id, status, reason,
                    granted_at, revocation_reason
                )
                VALUES (
                    'legacy-grant', 'legacy-admin', 'legacy-service', 'legacy-level',
                    'active', 'Legacy grant.', :granted_at, NULL
                )
                """
            ),
            {"granted_at": datetime.now(timezone.utc)},
        )

    def override_get_db():
        db = LegacySession()
        try:
            yield db
        finally:
            db.close()

    legacy_headers = auth_headers_for_employee(admin, LegacySession)
    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            response = client.get(
                "/access-grants",
                headers=legacy_headers,
            )
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 200
    assert response.json()[0]["revocation_reason"] == ""


def test_approving_access_request_creates_job_and_no_grant_yet():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Google Workspace",
            "User",
            "Create an api mock provisioning job without granting immediately.",
        )

        approved = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=admin_headers,
            json={"note": "Approved in test"},
        )
        assert approved.status_code == 200
        assert approved.json()["status"] == "approved"

        job = find_job_for_request(client, admin_headers, request["id"])
        assert job["status"] == ProvisioningStatus.PENDING.value
        assert job["provisioning_type"] == ProvisioningType.API_MOCK.value
        assert not active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_low_risk_request_auto_approves_and_creates_pending_job_without_grant():
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Low-risk viewer access should be approved by policy.",
        )

        job = find_job_for_request(client, admin_headers, request["id"])

    assert request["status"] == RequestStatus.APPROVED.value
    assert request["policy_name"] == "Low risk auto-approve"
    assert request["policy_effect"] == "auto_approve"
    assert request["decided_by"] is None
    assert job["status"] == ProvisioningStatus.PENDING.value
    assert job["created_by"] is None
    assert not active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_create_temporary_request_persists_expiry_and_rejects_past_expiry():
    future_expiry = datetime.now(timezone.utc) + timedelta(days=3)
    past_expiry = datetime.now(timezone.utc) - timedelta(minutes=1)
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Temporary viewer access should persist expiration.",
            expires_at=future_expiry,
        )
        service = find_service(client, requester_headers, "Figma")
        level = next(item for item in service["access_levels"] if item["name"] == "Editor")
        rejected = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee.id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Past temporary access should be rejected.",
                "expires_at": past_expiry.isoformat(),
            },
        )

    assert request["expires_at"] is not None
    assert datetime.fromisoformat(request["expires_at"]).date() == future_expiry.date()
    assert rejected.status_code == 422
    assert "expires_at must be in the future" in rejected.json()["detail"]


def test_create_temporary_request_requires_timezone_aware_expiry():
    future = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=3)
    date_only_expiry = future.date().isoformat()
    naive_expiry = future.replace(tzinfo=None).isoformat()
    z_expiry = future.isoformat().replace("+00:00", "Z")
    offset_expiry = future.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat()

    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        rejected_employee = create_test_employee()
        z_employee = create_test_employee()
        offset_employee = create_test_employee()
        service = find_service(client, requester_headers, "Figma")
        level = next(item for item in service["access_levels"] if item["name"] == "Editor")

        def request_with_expiry(employee_id: str, expires_at: str):
            return client.post(
                "/access-requests",
                headers=requester_headers,
                json={
                    "employee_id": employee_id,
                    "service_id": service["id"],
                    "access_level_id": level["id"],
                    "justification": "Temporary timezone validation request.",
                    "expires_at": expires_at,
                },
            )

        date_only = request_with_expiry(rejected_employee.id, date_only_expiry)
        naive = request_with_expiry(rejected_employee.id, naive_expiry)
        z_response = request_with_expiry(z_employee.id, z_expiry)
        offset_response = request_with_expiry(offset_employee.id, offset_expiry)

    assert date_only.status_code == 422
    assert naive.status_code == 422
    assert any("timezone-aware" in item["msg"] for item in date_only.json()["detail"])
    assert any("timezone-aware" in item["msg"] for item in naive.json()["detail"])
    assert z_response.status_code == 200
    assert offset_response.status_code == 200
    assert z_response.json()["expires_at"] is not None
    assert offset_response.json()["expires_at"] is not None


def test_temporary_auto_approved_request_provisions_grant_with_expiry_and_lineage():
    expiry = datetime.now(timezone.utc) + timedelta(days=5)
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Temporary low-risk viewer access should provision with lineage.",
            expires_at=expiry,
        )
        job = find_job_for_request(client, admin_headers, request["id"])
        grant_exists_before_run = active_grant_exists(
            employee.id,
            request["service"]["id"],
            request["access_level"]["id"],
        )
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert request["status"] == RequestStatus.APPROVED.value
    assert job["status"] == ProvisioningStatus.PENDING.value
    assert not grant_exists_before_run
    assert run.status_code == 200
    assert completed.status_code == 200
    with SessionLocal() as db:
        grant = db.scalar(
            select(AccessGrant).where(
                AccessGrant.employee_id == employee.id,
                AccessGrant.service_id == request["service"]["id"],
                AccessGrant.access_level_id == request["access_level"]["id"],
                AccessGrant.status == GrantStatus.ACTIVE.value,
            )
        )
        assert grant is not None
        assert grant.request_id == request["id"]
        assert grant.expires_at is not None
        assert grant.expires_at.date() == expiry.date()


def test_provisioning_blocks_when_temporary_request_expires_before_run_or_complete():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        run_target = create_test_employee()
        run_request = create_access_request_for_level(
            client,
            requester_headers,
            run_target.id,
            "Google Workspace",
            "User",
            "Temporary Google access will expire before run.",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        approve_access_request(client, admin_headers, run_request["id"])
        run_job = find_job_for_request(client, admin_headers, run_request["id"])

        complete_target = create_test_employee()
        complete_request = create_access_request_for_level(
            client,
            requester_headers,
            complete_target.id,
            "Figma",
            "Editor",
            "Temporary Figma access will expire before completion.",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        approve_access_request(client, admin_headers, complete_request["id"])
        complete_job = find_job_for_request(client, admin_headers, complete_request["id"])
        first_run = client.post(f"/provisioning-jobs/{complete_job['id']}/run", headers=admin_headers)
        assert first_run.status_code == 200

        with SessionLocal() as db:
            expired_run_request = db.get(AccessRequest, run_request["id"])
            expired_complete_request = db.get(AccessRequest, complete_request["id"])
            assert expired_run_request is not None
            assert expired_complete_request is not None
            expired_run_request.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            expired_complete_request.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            db.commit()

        run_response = client.post(f"/provisioning-jobs/{run_job['id']}/run", headers=admin_headers)
        complete_response = client.post(
            f"/provisioning-jobs/{complete_job['id']}/complete",
            headers=admin_headers,
        )

    assert run_response.status_code == 409
    assert complete_response.status_code == 409
    assert run_response.json()["detail"] == "Access request has expired"
    assert complete_response.json()["detail"] == "Access request has expired"
    assert not active_grant_exists(
        run_target.id,
        run_request["service"]["id"],
        run_request["access_level"]["id"],
    )
    assert not active_grant_exists(
        complete_target.id,
        complete_request["service"]["id"],
        complete_request["access_level"]["id"],
    )


def test_user_cannot_trigger_legacy_pending_auto_approval_by_id():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        employee_headers = auth_headers_for_employee(employee)
        service = find_service(client, admin_headers, "Figma")
        level = next(item for item in service["access_levels"] if item["name"] == "Viewer")
        with SessionLocal() as db:
            requester = db.scalar(select(Employee).where(Employee.email == "hr@accesshub.local"))
            assert requester is not None
            access_request = AccessRequest(
                requester_id=requester.id,
                employee_id=employee.id,
                service_id=service["id"],
                access_level_id=level["id"],
                justification="Legacy pending auto-approval should not be user-triggered.",
                status=RequestStatus.PENDING.value,
                policy_name="Low risk auto-approve",
                policy_effect="auto_approve",
                policy_snapshot={
                    "policy": {"name": "Low risk auto-approve", "effect": "auto_approve"},
                    "approval_steps": [],
                },
                approval_decision_summary={
                    "effect": "auto_approve",
                    "route": [],
                    "decisions": [],
                    "next_step": None,
                    "route_complete": False,
                },
            )
            db.add(access_request)
            db.commit()
            request_id = access_request.id

        approve = client.post(
            f"/access-requests/{request_id}/approve",
            headers=employee_headers,
            json={"note": "Trigger legacy auto approval"},
        )
        reject = client.post(
            f"/access-requests/{request_id}/reject",
            headers=employee_headers,
            json={"note": "Trigger legacy auto rejection"},
        )

    assert approve.status_code == 409
    assert reject.status_code == 409
    assert "processed by the policy engine" in approve.json()["detail"]
    assert "processed by the policy engine" in reject.json()["detail"]
    assert not provisioning_job_exists(request_id)
    with SessionLocal() as db:
        access_request = db.get(AccessRequest, request_id)
        assert access_request is not None
        assert access_request.status == RequestStatus.PENDING.value
        assert access_request.decided_by_id is None


def test_backfill_materializes_legacy_auto_policy_request_safely():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        service = find_service(client, admin_headers, "Figma")
        level = next(item for item in service["access_levels"] if item["name"] == "Viewer")
        with SessionLocal() as db:
            requester = db.scalar(select(Employee).where(Employee.email == "hr@accesshub.local"))
            assert requester is not None
            access_request = AccessRequest(
                requester_id=requester.id,
                employee_id=employee.id,
                service_id=service["id"],
                access_level_id=level["id"],
                justification="Legacy low-risk request should be completed by backfill.",
                status=RequestStatus.PENDING.value,
            )
            db.add(access_request)
            db.commit()
            request_id = access_request.id

        with SessionLocal() as db:
            backfill_access_request_policies(db)
            db.commit()

        job = find_job_for_request(client, admin_headers, request_id)

    assert job["status"] == ProvisioningStatus.PENDING.value
    assert job["created_by"] is None
    with SessionLocal() as db:
        access_request = db.get(AccessRequest, request_id)
        assert access_request is not None
        assert access_request.status == RequestStatus.APPROVED.value
        assert access_request.policy_effect == "auto_approve"
        assert access_request.decided_by_id is None
        assert access_request.approval_decision_summary["effect"] == "auto_approve"


def test_startup_backfills_expire_legacy_temporary_requests_without_stale_jobs():
    past_expiry = datetime.now(timezone.utc) - timedelta(days=1)
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        pending_employee = create_test_employee()
        approved_employee = create_test_employee()
        job_employee = create_test_employee()
        figma = find_service(client, admin_headers, "Figma")
        viewer = next(item for item in figma["access_levels"] if item["name"] == "Viewer")
        editor = next(item for item in figma["access_levels"] if item["name"] == "Editor")
        with SessionLocal() as db:
            requester = db.scalar(select(Employee).where(Employee.email == "hr@accesshub.local"))
            assert requester is not None
            pending_request = AccessRequest(
                requester_id=requester.id,
                employee_id=pending_employee.id,
                service_id=figma["id"],
                access_level_id=viewer["id"],
                justification="Expired low-risk request should not auto-approve during backfill.",
                status=RequestStatus.PENDING.value,
                expires_at=past_expiry,
            )
            approved_request = AccessRequest(
                requester_id=requester.id,
                employee_id=approved_employee.id,
                service_id=figma["id"],
                access_level_id=editor["id"],
                justification="Expired approved request should not receive a backfilled job.",
                status=RequestStatus.APPROVED.value,
                decision_note="Legacy approved.",
                decided_at=past_expiry,
                expires_at=past_expiry,
            )
            approved_request_with_job = AccessRequest(
                requester_id=requester.id,
                employee_id=job_employee.id,
                service_id=figma["id"],
                access_level_id=editor["id"],
                justification="Expired approved request should cancel an existing stale job.",
                status=RequestStatus.APPROVED.value,
                decision_note="Legacy approved.",
                decided_at=past_expiry,
                expires_at=past_expiry,
            )
            db.add_all([pending_request, approved_request, approved_request_with_job])
            db.flush()
            stale_job = ProvisioningJob(
                request_id=approved_request_with_job.id,
                provisioning_type=ProvisioningType.MANUAL.value,
                provisioning_config={},
            )
            db.add(stale_job)
            db.commit()
            request_ids = {
                "pending": pending_request.id,
                "approved": approved_request.id,
                "job": approved_request_with_job.id,
            }
            stale_job_id = stale_job.id

        with SessionLocal() as db:
            backfill_access_request_policies(db)
            backfill_provisioning_jobs(db)
            db.commit()

    with SessionLocal() as db:
        backfilled_request_ids = list(request_ids.values())
        requests = {
            access_request.id: access_request
            for access_request in db.scalars(
                select(AccessRequest).where(AccessRequest.id.in_(backfilled_request_ids))
            )
        }
        jobs = {
            job.request_id: job
            for job in db.scalars(
                select(ProvisioningJob).where(ProvisioningJob.request_id.in_(backfilled_request_ids))
            )
        }

        assert {request.status for request in requests.values()} == {RequestStatus.REJECTED.value}
        assert all(request.decision_note == "Expired before provisioning." for request in requests.values())
        assert request_ids["pending"] not in jobs
        assert request_ids["approved"] not in jobs
        assert jobs[request_ids["job"]].id == stale_job_id
        assert jobs[request_ids["job"]].status == ProvisioningStatus.CANCELED.value


def test_auto_approved_job_still_blocks_self_provisioning_actor():
    with TestClient(app) as client:
        manager_headers = auth_headers(client, "manager@accesshub.local")
        manager = client.get("/auth/me", headers=manager_headers).json()
        service = find_service(client, manager_headers, "Figma")
        level = next(item for item in service["access_levels"] if item["name"] == "Viewer")
        created = client.post(
            "/access-requests",
            headers=manager_headers,
            json={
                "employee_id": manager["id"],
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Self-service low-risk request still needs separate provisioning.",
            },
        )
        assert created.status_code == 200
        assert created.json()["status"] == RequestStatus.APPROVED.value
        job = find_job_for_request(client, manager_headers, created.json()["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=manager_headers)

    assert run.status_code == 403
    assert not active_grant_exists(manager["id"], service["id"], level["id"])


def test_default_policy_request_waits_until_eligible_approval_then_creates_job():
    employee = create_test_employee()
    employee_headers = auth_headers_for_employee(employee)
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Default medium access should wait for owner or security approval.",
        )

        self_approve = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=employee_headers,
            json={"note": "Self approval attempt"},
        )
        job_before_owner_approval = provisioning_job_exists(request["id"])
        owner_approve = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=manager_headers,
            json={"note": "Owner approval"},
        )
        job = find_job_for_request(client, manager_headers, request["id"])

    assert request["status"] == RequestStatus.PENDING.value
    assert request["policy_name"] == "Default owner approval"
    assert not job_before_owner_approval
    assert self_approve.status_code == 403
    assert owner_approve.status_code == 200
    assert owner_approve.json()["status"] == RequestStatus.APPROVED.value
    assert job["status"] == ProvisioningStatus.PENDING.value


def test_privileged_policy_requires_owner_then_distinct_security_admin():
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        owner_headers = auth_headers(client, "owner@accesshub.local")
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "GitHub",
            "Admin",
            "Privileged repository administration needs two approval stages.",
        )

        owner_approval = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves privileged access"},
        )
        job_before_security = provisioning_job_exists(request["id"])
        security_approval = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=admin_headers,
            json={"note": "Security approves privileged access"},
        )
        job = find_job_for_request(client, admin_headers, request["id"])

    assert request["status"] == RequestStatus.PENDING.value
    assert request["policy_name"] == "Privileged two-step approval"
    assert request["approval_decision_summary"]["next_step"]["kind"] == "service_owner"
    assert owner_approval.status_code == 200
    assert owner_approval.json()["status"] == RequestStatus.PENDING.value
    assert owner_approval.json()["approval_decision_summary"]["next_step"]["kind"] == "security_admin"
    assert not job_before_security
    assert security_approval.status_code == 200
    assert security_approval.json()["status"] == RequestStatus.APPROVED.value
    assert job["status"] == ProvisioningStatus.PENDING.value


def test_same_actor_cannot_satisfy_both_privileged_policy_steps():
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        service = find_service(client, admin_headers, "Google Workspace")
        level = next(item for item in service["access_levels"] if item["name"] == "Admin")
        created = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee.id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Same actor should not close both privileged approval stages.",
            },
        )

    assert created.status_code == 409
    assert "Approval route cannot be resolved" in created.json()["detail"]
    assert "distinct eligible actors" in created.json()["detail"]


def test_self_owned_privileged_request_is_rejected_as_unresolvable():
    with TestClient(app) as client:
        owner_headers = auth_headers(client, "owner@accesshub.local")
        admin_headers = auth_headers(client)
        owner = client.get("/auth/me", headers=owner_headers).json()
        service = find_service(client, owner_headers, "GitHub")
        level = next(item for item in service["access_levels"] if item["name"] == "Admin")
        created = client.post(
            "/access-requests",
            headers=owner_headers,
            json={
                "employee_id": owner["id"],
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Self-owned privileged route should not become dead pending.",
            },
        )
        requests = client.get("/access-requests", headers=admin_headers)

    assert created.status_code == 409
    assert "Approval route cannot be resolved" in created.json()["detail"]
    assert "Service owner approval" in created.json()["detail"]
    assert requests.status_code == 200
    assert not any(
        item["employee"]["id"] == owner["id"]
        and item["service"]["id"] == service["id"]
        and item["access_level"]["id"] == level["id"]
        and item["status"] == RequestStatus.PENDING.value
        for item in requests.json()
    )


def test_unauthorized_actor_cannot_approve_or_reject_policy_step():
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "GitHub",
            "Admin",
            "Non-owner manager should not decide GitHub privileged access.",
        )

        approve = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=manager_headers,
            json={"note": "Unauthorized approval"},
        )
        reject = client.post(
            f"/access-requests/{request['id']}/reject",
            headers=manager_headers,
            json={"note": "Unauthorized rejection"},
        )

    assert approve.status_code == 403
    assert reject.status_code == 403
    assert not provisioning_job_exists(request["id"])


def test_reject_by_eligible_policy_approver_rejects_without_job():
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Owner should be able to reject the pending policy step.",
        )

        rejected = client.post(
            f"/access-requests/{request['id']}/reject",
            headers=manager_headers,
            json={"note": "Rejected by service owner"},
        )

    assert rejected.status_code == 200
    assert rejected.json()["status"] == RequestStatus.REJECTED.value
    assert rejected.json()["approval_decisions"][0]["decision"] == "rejected"
    assert not provisioning_job_exists(request["id"])


def test_require_approval_request_notifies_next_approver():
    manager = seed_employee("manager@accesshub.local")
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Owner should be notified about a pending approval.",
        )

        response = client.get("/notifications?limit=100", headers=manager_headers)

    assert response.status_code == 200
    assert any(
        item["entity_id"] == request["id"]
        and item["event_type"] == "access_request.approval_required"
        and item["read_at"] is None
        for item in response.json()
    )
    assert notifications_for(
        entity_id=request["id"],
        event_type="access_request.approval_required",
        recipient_id=manager.id,
    )


def test_auto_approve_creates_request_job_notifications_and_mock_deliveries():
    requester = seed_employee("hr@accesshub.local")
    manager = seed_employee("manager@accesshub.local")
    admin = seed_employee("admin@accesshub.local")
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Auto-approved request should emit notifications.",
        )
        job = find_job_for_request(client, admin_headers, request["id"])

    request_notifications = notifications_for(
        entity_id=request["id"],
        event_type="access_request.auto_approved",
    )
    job_notifications = notifications_for(
        entity_id=job["id"],
        event_type="provisioning.job_created",
    )
    assert {item.recipient_id for item in request_notifications} == {requester.id, employee.id}
    assert {manager.id, admin.id}.issubset({item.recipient_id for item in job_notifications})
    all_notification_ids = {item.id for item in request_notifications + job_notifications}
    deliveries = notification_deliveries(all_notification_ids)
    assert len(deliveries) == len(all_notification_ids) * 3
    assert {"in_app", "email_mock", "slack_mock"}.issubset(
        {delivery.channel for delivery in deliveries}
    )


def test_privileged_owner_step_notifies_security_admin_for_next_step():
    admin = seed_employee("admin@accesshub.local")
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        owner_headers = auth_headers(client, "owner@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "GitHub",
            "Admin",
            "Security should be notified after the owner step.",
        )

        approved = client.post(
            f"/access-requests/{request['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approval"},
        )

    assert approved.status_code == 200
    assert approved.json()["approval_decision_summary"]["next_step"]["kind"] == "security_admin"
    assert notifications_for(
        entity_id=request["id"],
        event_type="access_request.approval_step_advanced",
        recipient_id=admin.id,
    )


def test_reject_notification_targets_requester_and_target_without_job_notification():
    requester = seed_employee("hr@accesshub.local")
    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Rejected request should notify requester and target only.",
        )

        rejected = client.post(
            f"/access-requests/{request['id']}/reject",
            headers=manager_headers,
            json={"note": "Reject for notification test"},
        )

    assert rejected.status_code == 200
    rejected_notifications = notifications_for(
        entity_id=request["id"],
        event_type="access_request.rejected",
    )
    assert {item.recipient_id for item in rejected_notifications} == {requester.id, employee.id}
    assert not notifications_for(entity_id=request["id"], event_type="provisioning.job_created")
    assert not provisioning_job_exists(request["id"])


def test_duplicate_active_grant_cannot_be_turned_into_usable_auto_grant():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        assert admin is not None
        assert figma is not None
        viewer = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        assert viewer is not None
        db.add(
            AccessGrant(
                employee_id=employee.id,
                service_id=figma.id,
                access_level_id=viewer.id,
                granted_by_id=admin.id,
                status=GrantStatus.ACTIVE.value,
                reason="Existing low-risk grant.",
            )
        )
        db.commit()

    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manager_headers = auth_headers(client, "manager@accesshub.local")
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Duplicate low-risk request must not create another usable grant.",
        )
        job = find_job_for_request(client, manager_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=manager_headers)
        complete = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=manager_headers)

    assert request["status"] == RequestStatus.APPROVED.value
    assert request["policy_effect"] == "auto_approve"
    assert run.status_code == 200
    assert complete.status_code == 409
    with SessionLocal() as db:
        active_count = len(
            list(
                db.scalars(
                    select(AccessGrant).where(
                        AccessGrant.employee_id == employee.id,
                        AccessGrant.service_id == request["service"]["id"],
                        AccessGrant.access_level_id == request["access_level"]["id"],
                        AccessGrant.status == GrantStatus.ACTIVE.value,
                    )
                )
            )
        )
    assert active_count == 1


def test_lifecycle_onboarding_uses_policy_engine_for_created_requests():
    manager = seed_employee("manager@accesshub.local")
    employee = create_test_employee(manager_id=manager.id, department_name="Engineering")
    with TestClient(app) as client:
        hr_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        response = client.post(
            "/lifecycle/onboarding",
            headers=hr_headers,
            json={"employee_id": employee.id},
        )
        requests = client.get("/access-requests", headers=admin_headers)

    assert response.status_code == 200
    employee_requests = [item for item in requests.json() if item["employee"]["id"] == employee.id]
    assert len(employee_requests) >= 3
    assert all(item["policy_name"] for item in employee_requests)
    assert all(item["approval_decision_summary"] for item in employee_requests)
    assert all(item["status"] == RequestStatus.PENDING.value for item in employee_requests)
    assert all(not provisioning_job_exists(item["id"]) for item in employee_requests)


def test_api_mock_run_creates_grant_and_completes_request():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Google Workspace",
            "User",
            "API mock should grant access when the job runs.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)

    assert run.status_code == 200
    payload = run.json()
    assert payload["status"] == ProvisioningStatus.COMPLETED.value
    assert payload["access_request"]["status"] == RequestStatus.COMPLETED.value
    assert active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_manual_completion_creates_grant():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client, requester_headers, employee.id, "Figma", "Editor"
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200
        assert run.json()["status"] == ProvisioningStatus.WAITING_MANUAL.value

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert completed.status_code == 200
    assert completed.json()["status"] == ProvisioningStatus.COMPLETED.value
    assert completed.json()["access_request"]["status"] == RequestStatus.COMPLETED.value
    assert active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_invite_run_then_completion_creates_grant():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client, requester_headers, employee.id, "Slack", "Member"
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200
        assert run.json()["status"] == ProvisioningStatus.WAITING_INVITE.value

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert completed.status_code == 200
    assert completed.json()["status"] == ProvisioningStatus.COMPLETED.value
    assert active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_manual_and_invite_runs_emit_waiting_notifications():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        manual_target = create_test_employee()
        invite_target = create_test_employee()
        manual_request = create_access_request_for_level(
            client,
            requester_headers,
            manual_target.id,
            "Figma",
            "Editor",
            "Manual provisioning should notify follow-up actors.",
        )
        invite_request = create_access_request_for_level(
            client,
            requester_headers,
            invite_target.id,
            "Slack",
            "Member",
            "Invite provisioning should notify target and follow-up actors.",
        )
        approve_access_request(client, admin_headers, manual_request["id"])
        approve_access_request(client, admin_headers, invite_request["id"])
        manual_job = find_job_for_request(client, admin_headers, manual_request["id"])
        invite_job = find_job_for_request(client, admin_headers, invite_request["id"])

        manual_run = client.post(f"/provisioning-jobs/{manual_job['id']}/run", headers=admin_headers)
        invite_run = client.post(f"/provisioning-jobs/{invite_job['id']}/run", headers=admin_headers)

    assert manual_run.status_code == 200
    assert invite_run.status_code == 200
    assert notifications_for(
        entity_id=manual_job["id"],
        event_type="provisioning.waiting_manual",
    )
    invite_notifications = notifications_for(
        entity_id=invite_job["id"],
        event_type="provisioning.waiting_invite",
    )
    assert invite_notifications
    assert invite_target.id in {item.recipient_id for item in invite_notifications}


def test_job_completion_emits_completed_notifications():
    requester = seed_employee("hr@accesshub.local")
    manager = seed_employee("manager@accesshub.local")
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Completed provisioning should notify interested parties.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert completed.status_code == 200
    completed_notifications = notifications_for(
        entity_id=job["id"],
        event_type="provisioning.completed",
    )
    assert {requester.id, employee.id, manager.id}.issubset(
        {item.recipient_id for item in completed_notifications}
    )


def test_hybrid_run_then_completion_creates_grant():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client, requester_headers, employee.id, "GitHub", "Read"
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200
        assert run.json()["status"] == ProvisioningStatus.WAITING_MANUAL.value
        assert any(step["step"] == "api_mock_step_completed" for step in run.json()["run_log"])

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert completed.status_code == 200
    assert completed.json()["status"] == ProvisioningStatus.COMPLETED.value
    assert active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_access_grant_expiration_filters_and_dashboard_counts_update():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        google = db.scalar(select(Service).where(Service.name == "Google Workspace"))
        assert admin is not None
        assert figma is not None
        assert google is not None
        figma_viewer = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        figma_editor = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Editor")
        )
        google_user = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == google.id, AccessLevel.name == "User")
        )
        google_admin = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == google.id, AccessLevel.name == "Admin")
        )
        assert figma_viewer is not None
        assert figma_editor is not None
        assert google_user is not None
        assert google_admin is not None
        expiring = AccessGrant(
            employee_id=employee.id,
            service_id=figma.id,
            access_level_id=figma_viewer.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Expiring dashboard grant.",
            expires_at=datetime.now(timezone.utc) + timedelta(days=2),
        )
        expired = AccessGrant(
            employee_id=employee.id,
            service_id=figma.id,
            access_level_id=figma_editor.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Expired dashboard grant.",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        pending_revocation = AccessGrant(
            employee_id=employee.id,
            service_id=google.id,
            access_level_id=google_user.id,
            granted_by_id=admin.id,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Pending dashboard grant.",
            expires_at=datetime.now(timezone.utc) - timedelta(days=2),
            expiration_processed_at=datetime.now(timezone.utc) - timedelta(hours=3),
        )
        permanent = AccessGrant(
            employee_id=employee.id,
            service_id=google.id,
            access_level_id=google_admin.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Permanent dashboard grant.",
        )
        db.add_all([expiring, expired, pending_revocation, permanent])
        db.commit()
        grant_ids = {
            "expiring": expiring.id,
            "expired": expired.id,
            "pending": pending_revocation.id,
            "permanent": permanent.id,
        }

    with TestClient(app) as client:
        headers = auth_headers(client)
        expiring_response = client.get("/access-grants?expiration_filter=expiring&within_days=7", headers=headers)
        expired_response = client.get("/access-grants?expiration_filter=expired", headers=headers)
        pending_response = client.get("/access-grants?expiration_filter=pending_revocation", headers=headers)
        permanent_response = client.get("/access-grants?expiration_filter=permanent", headers=headers)
        dashboard = client.get("/dashboard", headers=headers)

    assert expiring_response.status_code == 200
    assert expired_response.status_code == 200
    assert pending_response.status_code == 200
    assert permanent_response.status_code == 200
    assert grant_ids["expiring"] in {item["id"] for item in expiring_response.json()}
    assert grant_ids["expired"] in {item["id"] for item in expired_response.json()}
    assert grant_ids["pending"] in {item["id"] for item in pending_response.json()}
    assert grant_ids["permanent"] in {item["id"] for item in permanent_response.json()}
    assert dashboard.status_code == 200
    payload = dashboard.json()
    assert payload["expiring_grants"] >= 1
    assert payload["expired_active_grants"] >= 1
    assert payload["pending_revocations"] >= 1
    assert any(item["title"] == "Temporary access expiring soon" for item in payload["risk_items"])
    assert any(item["title"] == "Expired active access grants" for item in payload["risk_items"])
    assert any(item["title"] == "Access pending revocation" for item in payload["risk_items"])


def test_process_expired_access_grants_is_scoped_idempotent_audited_and_notifies():
    figma_employee = create_test_employee()
    github_employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        github = db.scalar(select(Service).where(Service.name == "GitHub"))
        assert admin is not None
        assert figma is not None
        assert github is not None
        figma_viewer = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        github_read = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == github.id, AccessLevel.name == "Read")
        )
        assert figma_viewer is not None
        assert github_read is not None
        figma_grant = AccessGrant(
            employee_id=figma_employee.id,
            service_id=figma.id,
            access_level_id=figma_viewer.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Expired Figma access.",
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        github_grant = AccessGrant(
            employee_id=github_employee.id,
            service_id=github.id,
            access_level_id=github_read.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Expired GitHub access.",
            expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        db.add_all([figma_grant, github_grant])
        db.commit()
        figma_grant_id = figma_grant.id
        github_grant_id = github_grant.id

    with TestClient(app) as client:
        manager_headers = auth_headers(client, "manager@accesshub.local")
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        admin_headers = auth_headers(client)
        auditor_response = client.post("/access-expirations/process", headers=auditor_headers)
        manager_response = client.post("/access-expirations/process", headers=manager_headers)
        manager_second = client.post("/access-expirations/process", headers=manager_headers)
        admin_response = client.post("/access-expirations/process", headers=admin_headers)

    assert auditor_response.status_code == 403
    assert manager_response.status_code == 200
    assert manager_response.json()["processed_grants"] >= 1
    assert figma_grant_id in manager_response.json()["grant_ids"]
    assert github_grant_id not in manager_response.json()["grant_ids"]
    assert manager_second.status_code == 200
    assert manager_second.json()["processed_grants"] == 0
    assert admin_response.status_code == 200
    assert github_grant_id in admin_response.json()["grant_ids"]
    with SessionLocal() as db:
        figma_grant = db.get(AccessGrant, figma_grant_id)
        github_grant = db.get(AccessGrant, github_grant_id)
        assert figma_grant is not None
        assert github_grant is not None
        assert figma_grant.status == GrantStatus.PENDING_REVOCATION.value
        assert github_grant.status == GrantStatus.PENDING_REVOCATION.value
        assert figma_grant.expiration_processed_at is not None
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.expiration_processed",
                AuditEvent.entity_id == figma_grant_id,
            )
        )
        notification = db.scalar(
            select(Notification).where(
                Notification.event_type == "access_grant.expiration_pending_revocation",
                Notification.entity_id == figma_grant_id,
            )
        )
        assert audit_event is not None
        assert notification is not None


def test_expiration_processing_creates_one_revocation_request_idempotently():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        assert admin is not None
        assert figma is not None
        level = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        assert level is not None
        grant = AccessGrant(
            employee_id=employee.id,
            service_id=figma.id,
            access_level_id=level.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Expired grant should create revocation request.",
            expires_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        db.add(grant)
        db.commit()
        grant_id = grant.id

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        first = client.post("/access-expirations/process", headers=admin_headers)
        second = client.post("/access-expirations/process", headers=admin_headers)

    assert first.status_code == 200
    assert grant_id in first.json()["grant_ids"]
    assert second.status_code == 200
    assert grant_id not in second.json()["grant_ids"]
    with SessionLocal() as db:
        requests = list(
            db.scalars(
                select(AccessRevocationRequest).where(
                    AccessRevocationRequest.access_grant_id == grant_id
                )
            )
        )
        assert len(requests) == 1
        assert requests[0].source == AccessRevocationSource.EXPIRATION.value
        assert requests[0].reason_code == AccessRevocationReasonCode.EXPIRED.value
        assert requests[0].status == AccessRevocationRequestStatus.PENDING_ACTION.value
        stored_grant = db.get(AccessGrant, grant_id)
        assert stored_grant is not None
        assert stored_grant.revocation_reason == "expired | Temporary access expired."
        assert stored_grant.revocation_reason.count("Temporary access expired.") == 1


def test_process_expired_temporary_requests_rejects_and_cancels_open_jobs():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        pending_target = create_test_employee()
        approved_target = create_test_employee()
        pending_request = create_access_request_for_level(
            client,
            requester_headers,
            pending_target.id,
            "Figma",
            "Editor",
            "Pending temporary request should expire.",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        approved_request = create_access_request_for_level(
            client,
            requester_headers,
            approved_target.id,
            "Slack",
            "Member",
            "Approved temporary request should expire and cancel job.",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        )
        approve_access_request(client, admin_headers, approved_request["id"])
        job = find_job_for_request(client, admin_headers, approved_request["id"])
        with SessionLocal() as db:
            for request_id in (pending_request["id"], approved_request["id"]):
                access_request = db.get(AccessRequest, request_id)
                assert access_request is not None
                access_request.expires_at = datetime.now(timezone.utc) - timedelta(minutes=10)
            db.commit()

        response = client.post("/access-expirations/process", headers=admin_headers)

    assert response.status_code == 200
    assert set(response.json()["request_ids"]).issuperset({pending_request["id"], approved_request["id"]})
    assert job["id"] in response.json()["job_ids"]
    with SessionLocal() as db:
        requests = list(
            db.scalars(
                select(AccessRequest).where(
                    AccessRequest.id.in_({pending_request["id"], approved_request["id"]})
                )
            )
        )
        job_record = db.get(ProvisioningJob, job["id"])
        assert {request.status for request in requests} == {RequestStatus.REJECTED.value}
        assert all(request.decided_at is not None for request in requests)
        assert job_record is not None
        assert job_record.status == ProvisioningStatus.CANCELED.value
        assert notifications_for(
            entity_id=approved_request["id"],
            event_type="access_request.expired",
        )


def test_revoke_pending_revocation_removes_vault_access_only_after_last_outstanding_grant():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        stripe = db.scalar(select(Service).where(Service.name == "Stripe"))
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Restricted billing API key"))
        assert admin is not None
        assert stripe is not None
        assert secret is not None
        stripe_read = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == stripe.id, AccessLevel.name == "Read-only")
        )
        assert stripe_read is not None
        stripe_extra = AccessLevel(
            service_id=stripe.id,
            name=f"Temporary audit {uuid4().hex}",
            description="Temporary audit access.",
            risk_score=6,
        )
        db.add(stripe_extra)
        db.flush()
        first_grant = AccessGrant(
            employee_id=employee.id,
            service_id=stripe.id,
            access_level_id=stripe_read.id,
            granted_by_id=admin.id,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Expired Stripe access.",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            expiration_processed_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        second_grant = AccessGrant(
            employee_id=employee.id,
            service_id=stripe.id,
            access_level_id=stripe_extra.id,
            granted_by_id=admin.id,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Second pending Stripe revocation.",
        )
        db.add_all([first_grant, second_grant])
        db.flush()
        db.add(
            SecretAccessGrant(
                secret_id=secret.id,
                employee_id=employee.id,
                access_grant_id=first_grant.id,
                granted_by_id=admin.id,
            )
        )
        db.commit()
        first_grant_id = first_grant.id
        second_grant_id = second_grant.id
        secret_id = secret.id

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        first_revoke = client.post(
            f"/access-grants/{first_grant_id}/revoke",
            headers=admin_headers,
            json={"reason": "Temporary access expired."},
        )
        assert first_revoke.status_code == 200
        assert first_revoke.json()["status"] == GrantStatus.REVOKED.value
        assert first_revoke.json()["revocation_reason"] == "Temporary access expired."
        with SessionLocal() as db:
            grant = db.get(AccessGrant, first_grant_id)
            assert grant is not None
            assert grant.revoked_by_id is not None
            assert grant.revoked_at is not None
            secret_grant_after_first = db.scalar(
                select(SecretAccessGrant).where(
                    SecretAccessGrant.secret_id == secret_id,
                    SecretAccessGrant.employee_id == employee.id,
                )
            )
            assert secret_grant_after_first is not None
            assert secret_grant_after_first.access_grant_id == second_grant_id
        second_revoke = client.post(
            f"/access-grants/{second_grant_id}/revoke",
            headers=admin_headers,
            json={"reason": "Second access no longer required."},
        )

    assert second_revoke.status_code == 200
    with SessionLocal() as db:
        remaining_secret_grant = db.scalar(
            select(SecretAccessGrant).where(
                SecretAccessGrant.secret_id == secret_id,
                SecretAccessGrant.employee_id == employee.id,
            )
        )
        assert remaining_secret_grant is None
    with SessionLocal() as db:
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.revoked",
                AuditEvent.entity_id == first_grant_id,
            )
        )
        notification = db.scalar(
            select(Notification).where(
                Notification.event_type == "access_grant.revoked",
                Notification.entity_id == first_grant_id,
            )
        )
        assert audit_event is not None
        assert notification is not None


def test_direct_access_grant_revoke_closes_open_revocation_request():
    fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    manager = fixture["manager"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        admin_headers = auth_headers(client)
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        direct = client.post(
            f"/access-grants/{grant.id}/revoke",
            headers=admin_headers,
            json={"reason": "Direct security cleanup."},
        )

    assert created.status_code == 200
    assert direct.status_code == 200
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "access_grant.revoked",
                AuditEvent.entity_id == grant.id,
            )
        )
        assert stored_request is not None
        assert stored_request.status == AccessRevocationRequestStatus.COMPLETED.value
        assert stored_request.evidence_note == "Direct security cleanup."
        assert event is not None
        assert event.event_metadata["revocation_request_id"] == created.json()["id"]


def test_notification_api_scopes_current_user_and_marks_only_own_notification():
    admin = seed_employee("admin@accesshub.local")
    employee = seed_employee("employee@accesshub.local")
    with SessionLocal() as db:
        employee_notification = Notification(
            recipient_id=employee.id,
            event_type="test.employee_notification",
            severity="info",
            title="Employee notification",
            body="Visible only to the employee.",
            entity_type="test",
            entity_id=f"employee-{uuid4().hex}",
            target_section="dashboard",
            metadata_json={"safe": True},
        )
        admin_notification = Notification(
            recipient_id=admin.id,
            event_type="test.admin_notification",
            severity="info",
            title="Admin notification",
            body="Visible only to the admin.",
            entity_type="test",
            entity_id=f"admin-{uuid4().hex}",
            target_section="dashboard",
            metadata_json={"safe": True},
        )
        db.add_all([employee_notification, admin_notification])
        db.commit()
        employee_notification_id = employee_notification.id
        admin_notification_id = admin_notification.id

    with TestClient(app) as client:
        employee_headers = auth_headers(client, "employee@accesshub.local")
        listed = client.get("/notifications?limit=100", headers=employee_headers)
        mark_other = client.post(
            f"/notifications/{admin_notification_id}/read",
            headers=employee_headers,
        )
        mark_own = client.post(
            f"/notifications/{employee_notification_id}/read",
            headers=employee_headers,
        )
        unread_count = client.get("/notifications/unread-count", headers=employee_headers)

    assert listed.status_code == 200
    listed_ids = {item["id"] for item in listed.json()}
    assert employee_notification_id in listed_ids
    assert admin_notification_id not in listed_ids
    assert mark_other.status_code == 404
    assert mark_own.status_code == 200
    assert mark_own.json()["read_at"] is not None
    assert unread_count.status_code == 200


def test_notification_delivery_endpoint_is_admin_or_auditor_only():
    employee = seed_employee("employee@accesshub.local")
    with SessionLocal() as db:
        notification = Notification(
            recipient_id=employee.id,
            event_type="test.delivery_endpoint",
            severity="info",
            title="Delivery endpoint test",
            body="Delivery endpoint access is privileged.",
            entity_type="test",
            entity_id=f"delivery-{uuid4().hex}",
            target_section="dashboard",
            metadata_json={},
        )
        db.add(notification)
        db.flush()
        db.add(
            NotificationDelivery(
                notification_id=notification.id,
                channel="email_mock",
                recipient_address=employee.email,
                status="sent",
                payload={"title": notification.title},
            )
        )
        db.commit()

    with TestClient(app) as client:
        employee_headers = auth_headers(client, "employee@accesshub.local")
        admin_headers = auth_headers(client)
        auditor_headers = auth_headers(client, "auditor@accesshub.local")

        employee_response = client.get("/notification-deliveries", headers=employee_headers)
        admin_response = client.get("/notification-deliveries", headers=admin_headers)
        auditor_response = client.get("/notification-deliveries", headers=auditor_headers)

    assert employee_response.status_code == 403
    assert admin_response.status_code == 200
    assert auditor_response.status_code == 200
    assert any(item["channel"] == "email_mock" for item in admin_response.json())


def test_notification_payload_redacts_vault_and_provisioning_details():
    plaintext = "sk_live_demo_restricted_8pQ4"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Stripe",
            "Read-only",
            "Vault notifications must not expose provisioning secrets.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)

    assert run.status_code == 200
    with SessionLocal() as db:
        stripe_secret = db.scalar(
            select(SecretRecord).where(SecretRecord.name == "Restricted billing API key")
        )
        assert stripe_secret is not None
        notifications = list(
            db.scalars(
                select(Notification).where(Notification.entity_id.in_({request["id"], job["id"]}))
            )
        )
        deliveries = list(
            db.scalars(
                select(NotificationDelivery).where(
                    NotificationDelivery.notification_id.in_({item.id for item in notifications})
                )
            )
        )

    serialized = json.dumps(
        {
            "notifications": [
                {
                    "event_type": item.event_type,
                    "title": item.title,
                    "body": item.body,
                    "metadata": item.metadata_json,
                }
                for item in notifications
            ],
            "deliveries": [delivery.payload for delivery in deliveries],
        },
        default=str,
    )
    assert plaintext not in serialized
    assert stripe_secret.encrypted_value not in serialized
    assert stripe_secret.id not in serialized
    assert "provisioning_config" not in serialized
    assert "secret_ids" not in serialized


def test_auditor_is_read_only():
    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        me = client.get("/auth/me", headers=auditor_headers).json()
        services = client.get("/services", headers=auditor_headers).json()
        level = services[0]["access_levels"][0]

        response = client.post(
            "/access-requests",
            headers=auditor_headers,
            json={
                "employee_id": me["id"],
                "service_id": services[0]["id"],
                "access_level_id": level["id"],
                "justification": "Auditor should not be able to create access requests.",
            },
        )

    assert response.status_code == 403


def test_auditor_cannot_write_revocations_and_hr_role_change_is_limited():
    fixture = create_revocation_fixture(ProvisioningType.API_MOCK.value)
    grant = fixture["grant"]
    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        hr_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        auditor_create = client.post(
            "/access-revocation-requests",
            headers=auditor_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        hr_forbidden_reason = client.post(
            "/access-revocation-requests",
            headers=hr_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        hr_created = client.post(
            "/access-revocation-requests",
            headers=hr_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.ROLE_CHANGE.value,
                "reason_note": "Role changed.",
            },
        )
        hr_approve = client.post(
            f"/access-revocation-requests/{hr_created.json()['id']}/approve",
            headers=hr_headers,
            json={"note": "HR cannot approve."},
        )
        admin_approve = client.post(
            f"/access-revocation-requests/{hr_created.json()['id']}/approve",
            headers=admin_headers,
            json={"note": "Security approval."},
        )
        hr_execute = client.post(
            f"/access-revocation-requests/{hr_created.json()['id']}/execute",
            headers=hr_headers,
            json={"evidence_note": "HR cannot execute."},
        )

    assert auditor_create.status_code == 403
    assert hr_forbidden_reason.status_code == 403
    assert hr_created.status_code == 200
    assert hr_created.json()["status"] == AccessRevocationRequestStatus.PENDING_APPROVAL.value
    assert hr_approve.status_code == 403
    assert admin_approve.status_code == 200
    assert hr_execute.status_code == 403


def test_auditor_cannot_mutate_provisioning_jobs():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Google Workspace",
            "User",
            "Auditor should not be able to run provisioning jobs.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        response = client.post(f"/provisioning-jobs/{job['id']}/run", headers=auditor_headers)

    assert response.status_code == 403


@pytest.mark.parametrize(
    "role",
    [
        UserRole.HR.value,
        UserRole.MANAGER.value,
        UserRole.SERVICE_OWNER.value,
        UserRole.AUDITOR.value,
        UserRole.SECURITY_ADMIN.value,
    ],
)
def test_hr_cannot_create_non_employee_roles(role: str):
    with TestClient(app) as client:
        headers = auth_headers(client, "hr@accesshub.local")
        response = client.post(
            "/employees",
            headers=headers,
            json={
                "full_name": "Privileged User",
                "email": f"privileged-{role}-{uuid4().hex}@accesshub.local",
                "title": role.replace("_", " ").title(),
                "role": role,
                "password": "demo12345",
            },
        )

    assert response.status_code == 403


@pytest.mark.parametrize("role", [role.value for role in UserRole])
def test_security_admin_can_create_any_role(role: str):
    with TestClient(app) as client:
        headers = auth_headers(client)
        response = client.post(
            "/employees",
            headers=headers,
            json={
                "full_name": "Admin Created User",
                "email": f"admin-created-{role}-{uuid4().hex}@accesshub.local",
                "title": role.replace("_", " ").title(),
                "role": role,
                "password": "demo12345",
            },
        )

    assert response.status_code == 200
    assert response.json()["role"] == role


def test_inactive_user_cannot_login_or_use_token():
    email = f"inactive-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        inactive_user = Employee(
            full_name="Inactive User",
            email=email,
            title="Former Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.TERMINATED.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(inactive_user)
        db.commit()
        user_id = inactive_user.id

    with TestClient(app) as client:
        login = client.post("/auth/login", json={"email": email, "password": "demo12345"})
        me = client.get(
            "/auth/me",
            headers=auth_headers_for_employee_id(user_id, UserRole.EMPLOYEE.value),
        )

    assert login.status_code == 403
    assert me.status_code == 403


def test_sidless_access_token_cannot_call_me():
    employee = seed_employee("admin@accesshub.local")
    token = create_access_token(employee.id, {"role": employee.role})

    with TestClient(app) as client:
        response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Session token required"


def test_password_login_returns_session_metadata_in_demo_password(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "demo_password")
    with TestClient(app) as client:
        response = client.post(
            "/auth/login",
            json={"email": "admin@accesshub.local", "password": "demo123"},
        )
        assert response.status_code == 200
        payload = response.json()
        session_response = client.get(
            "/auth/session",
            headers={"Authorization": f"Bearer {payload['access_token']}"},
        )

    assert payload["session_id"]
    assert payload["auth_method"] == "password"
    assert payload["provider_key"] == "demo-password"
    assert payload["mfa_required"] is False
    assert payload["mfa_status"] == "not_required"
    assert session_response.status_code == 200
    assert session_response.json()["session_id"] == payload["session_id"]


def test_password_login_is_disabled_in_oidc_mock(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc_mock")
    with TestClient(app) as client:
        response = client.post(
            "/auth/login",
            json={"email": "admin@accesshub.local", "password": "demo123"},
        )

    assert response.status_code == 403
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.action == "auth.password_disabled_attempt")
            .order_by(AuditEvent.created_at.desc())
        )
        assert event is not None
        assert "demo123" not in json.dumps(event.event_metadata)


def test_mock_oidc_maps_existing_active_employee_and_updates_identity(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc_mock")
    subject = f"mock-subject-{uuid4().hex}"
    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "employee@accesshub.local",
                "external_subject": subject,
                "claims": {"sub": subject, "email": "employee@accesshub.local", "groups": ["engineering"]},
            },
        )
        assert response.status_code == 200
        token = response.json()["access_token"]

        update_response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "employee@accesshub.local",
                "external_subject": subject,
                "claims": {"sub": subject, "email": "employee@accesshub.local", "groups": ["engineering", "backend"]},
            },
        )
        me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})

    assert update_response.status_code == 200
    assert me.status_code == 200
    assert me.json()["email"] == "employee@accesshub.local"
    with SessionLocal() as db:
        provider = db.scalar(select(AuthProvider).where(AuthProvider.key == "mock-corporate"))
        identity = db.scalar(
            select(AuthIdentity).where(
                AuthIdentity.provider_id == provider.id,
                AuthIdentity.external_subject == subject,
            )
        )
        assert identity is not None
        assert identity.external_email == "employee@accesshub.local"
        assert identity.claims_snapshot["groups"] == ["engineering", "backend"]


def test_inactive_user_cannot_login_via_mock_oidc(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc_mock")
    email = f"inactive-oidc-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        db.add(
            Employee(
                full_name="Inactive OIDC User",
                email=email,
                title="Former Engineer",
                role=UserRole.EMPLOYEE.value,
                status=EmployeeStatus.TERMINATED.value,
                password_hash=hash_password("demo12345"),
            )
        )
        db.commit()

    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={"provider_key": "mock-corporate", "email": email, "claims": {"sub": email}},
        )

    assert response.status_code == 403


def test_mock_oidc_rejects_missing_employee_untrusted_domain_and_unsatisfied_mfa(
    monkeypatch: pytest.MonkeyPatch,
):
    set_auth_mode(monkeypatch, "oidc_mock")
    with TestClient(app) as client:
        missing_employee = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": f"missing-{uuid4().hex}@accesshub.local",
                "claims": {"sub": "missing-subject"},
            },
        )
        untrusted_domain = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": f"user-{uuid4().hex}@example.test",
                "claims": {"sub": "untrusted-subject"},
            },
        )

    set_auth_mode(monkeypatch, "oidc_mock", mfa_required=True)
    with TestClient(app) as client:
        mfa_unsatisfied = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "admin@accesshub.local",
                "claims": {"sub": "admin-mfa-unsatisfied", "amr": ["pwd"]},
            },
        )
        mfa_boolean_only = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "admin@accesshub.local",
                "claims": {"sub": "admin-mfa-client-boolean", "amr": ["pwd"]},
                "mfa_satisfied": True,
            },
        )

    assert missing_employee.status_code == 403
    assert untrusted_domain.status_code == 403
    assert mfa_unsatisfied.status_code == 403
    assert mfa_boolean_only.status_code == 403
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.action == "auth.mfa_not_satisfied")
            .order_by(AuditEvent.created_at.desc())
        )
        assert event is not None


def test_mock_oidc_accepts_valid_configured_mfa_claim(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc_mock", mfa_required=True)
    subject = f"admin-mfa-satisfied-{uuid4().hex}"
    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "admin@accesshub.local",
                "external_subject": subject,
                "claims": {"sub": subject, "email": "admin@accesshub.local", "amr": ["pwd", "mfa"]},
            },
        )
        assert response.status_code == 200
        payload = response.json()
        me = client.get("/auth/me", headers={"Authorization": f"Bearer {payload['access_token']}"})

    assert payload["mfa_required"] is True
    assert payload["mfa_status"] == "satisfied"
    assert me.status_code == 200


def test_mock_oidc_role_claims_do_not_elevate_employee_role(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc_mock")
    subject = f"role-spoof-{uuid4().hex}"
    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "employee@accesshub.local",
                "external_subject": subject,
                "claims": {"sub": subject, "email": "employee@accesshub.local", "role": "security_admin"},
            },
        )
        assert response.status_code == 200
        me = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {response.json()['access_token']}"},
        )

    assert me.status_code == 200
    assert me.json()["role"] == UserRole.EMPLOYEE.value
    with SessionLocal() as db:
        employee = db.scalar(select(Employee).where(Employee.email == "employee@accesshub.local"))
        assert employee.role == UserRole.EMPLOYEE.value
        mismatch = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.action == "auth.role_claim_mismatch", AuditEvent.entity_id == employee.id)
            .order_by(AuditEvent.created_at.desc())
        )
        assert mismatch is not None


def test_oidc_mode_does_not_enable_mock_oidc_login(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "oidc", mock_oidc_enabled=True)
    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "admin@accesshub.local",
                "claims": {"sub": "admin-real-oidc-mode"},
            },
        )

    assert response.status_code == 403


def test_logout_revokes_session_and_token_cannot_call_me(monkeypatch: pytest.MonkeyPatch):
    set_auth_mode(monkeypatch, "demo_password")
    with TestClient(app) as client:
        login_response = client.post(
            "/auth/login",
            json={"email": "admin@accesshub.local", "password": "demo123"},
        )
        assert login_response.status_code == 200
        payload = login_response.json()
        headers = {"Authorization": f"Bearer {payload['access_token']}"}
        assert client.get("/auth/me", headers=headers).status_code == 200
        logout_response = client.post("/auth/logout", headers=headers)
        revoked_me = client.get("/auth/me", headers=headers)

    assert logout_response.status_code == 200
    assert logout_response.json()["revoked"] is True
    assert revoked_me.status_code == 401
    with SessionLocal() as db:
        auth_session = db.get(AuthSession, payload["session_id"])
        assert auth_session is not None
        assert auth_session.revoked_at is not None


def test_startup_migration_creates_auth_tables_and_indexes_idempotently(tmp_path):
    clean_db = tmp_path / "clean-auth-tables.db"
    clean_engine = create_engine(f"sqlite+pysqlite:///{clean_db}")
    CleanSession = sessionmaker(
        bind=clean_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )

    run_startup_migrations(clean_engine, CleanSession)
    run_startup_migrations(clean_engine, CleanSession)

    inspector = inspect(clean_engine)
    assert inspector.has_table("auth_providers")
    assert inspector.has_table("auth_identities")
    assert inspector.has_table("auth_sessions")
    with clean_engine.connect() as connection:
        session_indexes = connection.execute(
            text("PRAGMA index_list('auth_sessions')")
        ).mappings().all()
        identity_indexes = connection.execute(
            text("PRAGMA index_list('auth_identities')")
        ).mappings().all()
        assert {
            "ix_auth_sessions_employee_id",
            "ix_auth_sessions_provider_key",
            "ix_auth_sessions_expires_at",
            "ix_auth_sessions_revoked_at",
        }.issubset({index["name"] for index in session_indexes})
        assert any(
            index["unique"] == 1
            and sqlite_index_columns(connection, index["name"]) == ["provider_id", "external_subject"]
            for index in identity_indexes
        )


def test_auth_audit_and_identity_claims_do_not_store_sensitive_mock_oidc_values(
    monkeypatch: pytest.MonkeyPatch,
):
    set_auth_mode(monkeypatch, "oidc_mock")
    subject = f"sensitive-claims-{uuid4().hex}"
    sensitive_values = [
        "raw-id-token-value",
        "mock-password-value",
        "oidc-code-value",
        "client-secret-value",
        "raw-api-key-value",
    ]
    with TestClient(app) as client:
        response = client.post(
            "/auth/oidc/mock/callback",
            json={
                "provider_key": "mock-corporate",
                "email": "admin@accesshub.local",
                "external_subject": subject,
                "claims": {
                    "sub": subject,
                    "email": "admin@accesshub.local",
                    "id_token": sensitive_values[0],
                    "password": sensitive_values[1],
                    "code": sensitive_values[2],
                    "client_secret": sensitive_values[3],
                    "api_key": sensitive_values[4],
                    "unknown_profile": "unknown-claim-value",
                    "groups": ["security"],
                },
            },
        )

    assert response.status_code == 200
    with SessionLocal() as db:
        provider = db.scalar(select(AuthProvider).where(AuthProvider.key == "mock-corporate"))
        identity = db.scalar(
            select(AuthIdentity).where(
                AuthIdentity.provider_id == provider.id,
                AuthIdentity.external_subject == subject,
            )
        )
        assert identity is not None
        events = list(
            db.scalars(
                select(AuditEvent).where(
                    AuditEvent.action.in_(
                        [
                            "auth.identity_linked",
                            "auth.mock_sso_login",
                            "auth.login_success",
                        ]
                    )
                )
            )
        )
    stored_payload = json.dumps(
        {
            "claims_snapshot": identity.claims_snapshot,
            "audit": [
                {"summary": event.summary, "metadata": event.event_metadata}
                for event in events
            ],
        },
        sort_keys=True,
    )
    for value in sensitive_values:
        assert value not in stored_payload
    assert "unknown-claim-value" not in stored_payload
    assert "api_key" not in identity.claims_snapshot
    assert "unknown_profile" not in identity.claims_snapshot


def test_employee_sees_only_own_grants_and_requests():
    with TestClient(app) as client:
        headers = auth_headers(client, "employee@accesshub.local")
        me = client.get("/auth/me", headers=headers).json()

        requests = client.get("/access-requests", headers=headers)
        grants = client.get("/access-grants?status_filter=active", headers=headers)

    assert requests.status_code == 200
    assert grants.status_code == 200
    assert requests.json()
    assert grants.json()
    assert all(item["employee"]["id"] == me["id"] for item in requests.json())
    assert all(item["employee"]["id"] == me["id"] for item in grants.json())


def test_owned_service_scope_applies_for_non_service_owner_role():
    with TestClient(app) as client:
        headers = auth_headers(client, "manager@accesshub.local")

        requests = client.get("/access-requests", headers=headers)
        grants = client.get("/access-grants?status_filter=active", headers=headers)

    assert requests.status_code == 200
    assert grants.status_code == 200
    assert any(
        item["employee"]["email"] == "marketer@accesshub.local" and item["service"]["name"] == "Slack"
        for item in requests.json()
    )
    assert any(
        item["employee"]["email"] == "marketer@accesshub.local" and item["service"]["name"] == "Figma"
        for item in grants.json()
    )


def test_provisioning_job_list_scoping():
    employee = create_test_employee()
    employee_headers = auth_headers_for_employee(employee)
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        owner_headers = auth_headers(client, "owner@accesshub.local")

        google_request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Google Workspace",
            "User",
            "Employee should see their own Google provisioning job.",
        )
        github_request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "GitHub",
            "Read",
            "Service owner should see the GitHub provisioning job.",
        )
        approve_access_request(client, admin_headers, google_request["id"])
        approve_access_request(client, admin_headers, github_request["id"])
        google_job = find_job_for_request(client, admin_headers, google_request["id"])
        github_job = find_job_for_request(client, admin_headers, github_request["id"])

        employee_jobs = client.get("/provisioning-jobs", headers=employee_headers)
        owner_jobs = client.get("/provisioning-jobs", headers=owner_headers)

    assert employee_jobs.status_code == 200
    assert owner_jobs.status_code == 200
    employee_job_ids = {job["id"] for job in employee_jobs.json()}
    owner_job_ids = {job["id"] for job in owner_jobs.json()}
    assert {google_job["id"], github_job["id"]}.issubset(employee_job_ids)
    assert github_job["id"] in owner_job_ids
    assert google_job["id"] not in owner_job_ids


def test_lifecycle_plans_are_restricted_to_lifecycle_operators():
    with TestClient(app) as client:
        employee_headers = auth_headers(client, "employee@accesshub.local")
        hr_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)

        employee_response = client.get("/lifecycle/plans", headers=employee_headers)
        hr_response = client.get("/lifecycle/plans", headers=hr_headers)
        admin_response = client.get("/lifecycle/plans", headers=admin_headers)

    assert employee_response.status_code == 403
    assert hr_response.status_code == 200
    assert admin_response.status_code == 200


def test_manager_cannot_request_for_non_report():
    marketer = seed_employee("marketer@accesshub.local")
    with TestClient(app) as client:
        headers = auth_headers(client, "manager@accesshub.local")
        service = find_service(client, headers, "Google Workspace")
        level = service["access_levels"][0]

        response = client.post(
            "/access-requests",
            headers=headers,
            json={
                "employee_id": marketer.id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Manager should not request access for another team.",
            },
        )

    assert response.status_code == 403


def test_service_owner_cannot_self_approve_request():
    with TestClient(app) as client:
        headers = auth_headers(client, "owner@accesshub.local")
        me = client.get("/auth/me", headers=headers).json()
        service = find_service(client, headers, "GitHub")
        level = next(item for item in service["access_levels"] if item["name"] == "Write")
        created = client.post(
            "/access-requests",
            headers=headers,
            json={
                "employee_id": me["id"],
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Temporary self-service access request.",
            },
        )
        assert created.status_code == 200

        approved = client.post(
            f"/access-requests/{created.json()['id']}/approve",
            headers=headers,
            json={"note": "Self approval attempt"},
        )

    assert approved.status_code == 403


def test_service_owner_cannot_self_provision():
    with TestClient(app) as client:
        owner_headers = auth_headers(client, "owner@accesshub.local")
        admin_headers = auth_headers(client)
        owner = client.get("/auth/me", headers=owner_headers).json()
        service = find_service(client, owner_headers, "GitHub")
        level = next(item for item in service["access_levels"] if item["name"] == "Read")
        created = client.post(
            "/access-requests",
            headers=owner_headers,
            json={
                "employee_id": owner["id"],
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Owner self-provisioning should be blocked by the job engine.",
            },
        )
        assert created.status_code == 200
        approve_access_request(client, admin_headers, created.json()["id"])
        job = find_job_for_request(client, admin_headers, created.json()["id"])

        response = client.post(f"/provisioning-jobs/{job['id']}/run", headers=owner_headers)

    assert response.status_code == 403
    assert not active_grant_exists(owner["id"], service["id"], level["id"])


def test_security_admin_cannot_self_approve_or_provision():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        owner_headers = auth_headers(client, "owner@accesshub.local")
        admin = client.get("/auth/me", headers=admin_headers).json()
        service = find_service(client, admin_headers, "GitHub")
        level = next(item for item in service["access_levels"] if item["name"] == "Read")
        created = client.post(
            "/access-requests",
            headers=admin_headers,
            json={
                "employee_id": admin["id"],
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Security admin self-service should require another approver.",
            },
        )
        assert created.status_code == 200

        self_approve = client.post(
            f"/access-requests/{created.json()['id']}/approve",
            headers=admin_headers,
            json={"note": "Self approval attempt"},
        )
        owner_approve = client.post(
            f"/access-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Approved by service owner"},
        )
        job = find_job_for_request(client, admin_headers, created.json()["id"])
        self_run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        self_complete = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert self_approve.status_code == 403
    assert owner_approve.status_code == 200
    assert self_run.status_code == 403
    assert self_complete.status_code == 403
    assert not active_grant_exists(admin["id"], service["id"], level["id"])


def test_vault_metadata_is_filtered_by_visibility():
    with TestClient(app) as client:
        employee_headers = auth_headers(client, "employee@accesshub.local")
        owner_headers = auth_headers(client, "owner@accesshub.local")
        admin_headers = auth_headers(client)

        employee_secrets = client.get("/vault/secrets", headers=employee_headers)
        owner_secrets = client.get("/vault/secrets", headers=owner_headers)
        admin_secrets = client.get("/vault/secrets", headers=admin_headers)

    assert employee_secrets.status_code == 200
    assert employee_secrets.json() == []
    assert owner_secrets.status_code == 200
    assert [secret["name"] for secret in owner_secrets.json()] == ["Release automation token"]
    assert owner_secrets.json()[0]["can_reveal"] is True
    assert owner_secrets.json()[0]["can_rotate"] is True
    assert admin_secrets.status_code == 200
    assert len(admin_secrets.json()) >= 2


def test_dashboard_secret_rotation_counts_follow_vault_visibility_for_employee():
    employee = create_test_employee()
    headers = auth_headers_for_employee(employee)
    with TestClient(app) as client:
        visible_secrets = client.get("/vault/secrets", headers=headers)
        dashboard = client.get("/dashboard", headers=headers)

    assert visible_secrets.status_code == 200
    assert dashboard.status_code == 200
    visible_rotation_count = sum(
        1
        for secret in visible_secrets.json()
        if secret["rotation_status"] in {"required", "overdue"}
    )
    assert visible_secrets.json() == []
    assert dashboard.json()["overdue_secret_rotations"] == visible_rotation_count == 0
    assert all(item["title"] != "Overdue secret rotations" for item in dashboard.json()["risk_items"])


def test_vault_provisioning_grants_configured_secret_access_without_exposing_plaintext():
    plaintext = "sk_live_demo_restricted_8pQ4"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Stripe",
            "Read-only",
            "Vault provisioning should grant configured secret access.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])
        assert job["provisioning_type"] == ProvisioningType.VAULT.value

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200
        payload = run.json()
        assert payload["status"] == ProvisioningStatus.COMPLETED.value
        assert plaintext not in json.dumps(payload)

        employee_headers = auth_headers_for_employee(employee)
        visible_secrets = client.get("/vault/secrets", headers=employee_headers)

    assert visible_secrets.status_code == 200
    secret_payload = next(item for item in visible_secrets.json() if item["service"]["name"] == "Stripe")
    assert "value" not in secret_payload
    assert secret_payload["masked_hint"] != plaintext
    assert secret_payload["can_reveal"] is True
    with SessionLocal() as db:
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Restricted billing API key"))
        assert secret is not None
        assert secret.encrypted_value != plaintext
        secret_grant = db.scalar(
            select(SecretAccessGrant).where(
                SecretAccessGrant.secret_id == secret.id,
                SecretAccessGrant.employee_id == employee.id,
            )
        )
        assert secret_grant is not None
        access_grant = db.scalar(
            select(AccessGrant).where(
                AccessGrant.employee_id == employee.id,
                AccessGrant.service_id == secret.service_id,
                AccessGrant.status == GrantStatus.ACTIVE.value,
            )
        )
        assert access_grant is not None
        assert secret_grant.access_grant_id == access_grant.id

    with TestClient(app) as client:
        employee_headers = auth_headers_for_employee(employee)
        reveal = client.post(
            f"/vault/secrets/{secret_payload['id']}/reveal",
            headers=employee_headers,
            json={
                "reason": "Provisioning reveal validation",
                "acknowledged_sensitive_access": True,
            },
        )

    assert reveal.status_code == 200
    assert reveal.json()["value"] == plaintext
    assert reveal.json()["current_version"] == secret_payload["current_version"]


def test_provisioning_config_is_not_exposed_to_employee():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Stripe",
            "Read-only",
            "Employee should not see provisioning secret identifiers.",
        )
        approve_access_request(client, admin_headers, request["id"])
        employee_headers = auth_headers_for_employee(employee)

        services = client.get("/services", headers=employee_headers)
        jobs = client.get("/provisioning-jobs", headers=employee_headers)

    assert services.status_code == 200
    assert jobs.status_code == 200
    assert all("provisioning_config" not in service for service in services.json())
    employee_job = next(job for job in jobs.json() if job["access_request"]["id"] == request["id"])
    assert "provisioning_config" not in employee_job
    assert "provisioning_config" not in employee_job["access_request"]["service"]
    with SessionLocal() as db:
        stripe_secret = db.scalar(
            select(SecretRecord).where(SecretRecord.name == "Restricted billing API key")
        )
        assert stripe_secret is not None
    serialized = json.dumps({"services": services.json(), "jobs": jobs.json()})
    assert stripe_secret.id not in serialized


def create_linked_vault_grant_fixture(
    *,
    max_reveals: int | None = None,
    secret_grant_expires_at: datetime | None = None,
    access_grant_expires_at: datetime | None = None,
) -> dict[str, str]:
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Restricted billing API key"))
        assert admin is not None
        assert secret is not None
        level = db.scalar(
            select(AccessLevel).where(
                AccessLevel.service_id == secret.service_id,
                AccessLevel.name == "Read-only",
            )
        )
        assert level is not None
        access_grant = AccessGrant(
            employee_id=employee.id,
            service_id=secret.service_id,
            access_level_id=level.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Linked vault reveal fixture.",
            expires_at=access_grant_expires_at,
        )
        db.add(access_grant)
        db.flush()
        secret_grant = SecretAccessGrant(
            secret_id=secret.id,
            employee_id=employee.id,
            granted_by_id=admin.id,
            access_grant_id=access_grant.id,
            expires_at=secret_grant_expires_at,
            max_reveals=max_reveals,
        )
        db.add(secret_grant)
        db.commit()
        return {
            "employee_id": employee.id,
            "employee_role": employee.role,
            "secret_id": secret.id,
            "service_id": secret.service_id,
            "access_grant_id": access_grant.id,
            "secret_grant_id": secret_grant.id,
        }


def test_vault_metadata_and_versions_are_metadata_only():
    plaintext = "sk_live_demo_restricted_8pQ4"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        secrets = client.get("/vault/secrets", headers=admin_headers)
        assert secrets.status_code == 200
        stripe_secret = next(item for item in secrets.json() if item["name"] == "Restricted billing API key")
        versions = client.get(f"/vault/secrets/{stripe_secret['id']}/versions", headers=admin_headers)

    assert versions.status_code == 200
    with SessionLocal() as db:
        record = db.get(SecretRecord, stripe_secret["id"])
        assert record is not None
        version = db.scalar(
            select(SecretVersion).where(
                SecretVersion.secret_id == record.id,
                SecretVersion.version_number == record.current_version,
            )
        )
        assert version is not None
        configured_service = db.get(Service, record.service_id)
        configured_ids = (configured_service.provisioning_config or {}).get("secret_ids") or []

    for item in secrets.json():
        assert "value" not in item
        assert "encrypted_value" not in item
        assert "provisioning_config" not in item["service"]
    for item in versions.json():
        assert "value" not in item
        assert "encrypted_value" not in item

    serialized = json.dumps({"secrets": secrets.json(), "versions": versions.json()}, default=str)
    assert plaintext not in serialized
    assert record.encrypted_value not in serialized
    assert version.encrypted_value not in serialized
    assert "provisioning_config" not in serialized
    assert "secret_ids" not in serialized
    assert configured_ids == [stripe_secret["id"]]


def test_auditor_cannot_reveal_even_with_explicit_secret_grant():
    ensure_app_started()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        auditor = db.scalar(select(Employee).where(Employee.email == "auditor@accesshub.local"))
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Restricted billing API key"))
        assert admin is not None
        assert auditor is not None
        assert secret is not None
        existing = db.scalar(
            select(SecretAccessGrant).where(
                SecretAccessGrant.secret_id == secret.id,
                SecretAccessGrant.employee_id == auditor.id,
            )
        )
        if existing is None:
            db.add(
                SecretAccessGrant(
                    secret_id=secret.id,
                    employee_id=auditor.id,
                    granted_by_id=admin.id,
                )
            )
        else:
            existing.can_reveal = True
            existing.expires_at = None
            existing.max_reveals = None
            existing.reveals_used = 0
        db.commit()
        secret_id = secret.id

    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        response = client.post(
            f"/vault/secrets/{secret_id}/reveal",
            headers=auditor_headers,
            json={
                "reason": "Auditor grant should not reveal",
                "acknowledged_sensitive_access": True,
            },
        )

    assert response.status_code == 403


def test_vault_reveal_rejects_whitespace_reason_without_plaintext_leak():
    plaintext = "ghp_demo_release_token_9xL2"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        secrets = client.get("/vault/secrets", headers=admin_headers)
        assert secrets.status_code == 200
        secret = next(item for item in secrets.json() if item["name"] == "Release automation token")
        response = client.post(
            f"/vault/secrets/{secret['id']}/reveal",
            headers=admin_headers,
            json={
                "reason": "        ",
                "acknowledged_sensitive_access": True,
            },
        )

    assert response.status_code == 422
    assert plaintext not in response.text


@pytest.mark.parametrize(
    "payload",
    [
        {"reason": "Validate acknowledgement"},
        {"reason": "Validate acknowledgement", "acknowledged_sensitive_access": False},
    ],
)
def test_vault_reveal_requires_sensitive_acknowledgement_without_plaintext_leak(payload: dict[str, object]):
    plaintext = "ghp_demo_release_token_9xL2"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        secrets = client.get("/vault/secrets", headers=admin_headers)
        assert secrets.status_code == 200
        secret = next(item for item in secrets.json() if item["name"] == "Release automation token")
        response = client.post(
            f"/vault/secrets/{secret['id']}/reveal",
            headers=admin_headers,
            json=payload,
        )

    assert response.status_code in {400, 422}
    assert plaintext not in response.text


def test_explicit_secret_grant_requires_active_lease_and_linked_access_grant():
    fixture = create_linked_vault_grant_fixture()
    headers = auth_headers_for_employee_id(fixture["employee_id"], fixture["employee_role"])
    reveal_body = {
        "reason": "Validate linked vault access",
        "acknowledged_sensitive_access": True,
    }
    with TestClient(app) as client:
        visible = client.get("/vault/secrets", headers=headers)
        allowed = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)

    assert visible.status_code == 200
    assert any(item["id"] == fixture["secret_id"] and item["can_reveal"] is True for item in visible.json())
    assert allowed.status_code == 200

    with SessionLocal() as db:
        secret_grant = db.get(SecretAccessGrant, fixture["secret_grant_id"])
        assert secret_grant is not None
        secret_grant.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    with TestClient(app) as client:
        expired = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)
    assert expired.status_code == 403

    with SessionLocal() as db:
        secret_grant = db.get(SecretAccessGrant, fixture["secret_grant_id"])
        assert secret_grant is not None
        secret_grant.expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
        secret_grant.max_reveals = 1
        secret_grant.reveals_used = 1
        db.commit()
    with TestClient(app) as client:
        exhausted = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)
    assert exhausted.status_code == 403

    with SessionLocal() as db:
        secret_grant = db.get(SecretAccessGrant, fixture["secret_grant_id"])
        access_grant = db.get(AccessGrant, fixture["access_grant_id"])
        assert secret_grant is not None
        assert access_grant is not None
        secret_grant.max_reveals = None
        secret_grant.reveals_used = 0
        access_grant.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    with TestClient(app) as client:
        linked_expired = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)
    assert linked_expired.status_code == 403

    with SessionLocal() as db:
        access_grant = db.get(AccessGrant, fixture["access_grant_id"])
        assert access_grant is not None
        access_grant.expires_at = None
        access_grant.status = GrantStatus.REVOKED.value
        db.commit()
    with TestClient(app) as client:
        linked_revoked = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)
    assert linked_revoked.status_code == 403


def test_secret_grant_read_once_is_consumed_after_reveal():
    fixture = create_linked_vault_grant_fixture(max_reveals=1)
    headers = auth_headers_for_employee_id(fixture["employee_id"], fixture["employee_role"])
    reveal_body = {
        "reason": "Validate one time reveal",
        "acknowledged_sensitive_access": True,
    }
    with TestClient(app) as client:
        first = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)
        second = client.post(f"/vault/secrets/{fixture['secret_id']}/reveal", headers=headers, json=reveal_body)

    assert first.status_code == 200
    assert first.json()["read_once_consumed"] is True
    assert second.status_code == 403
    with SessionLocal() as db:
        grant = db.get(SecretAccessGrant, fixture["secret_grant_id"])
        assert grant is not None
        assert grant.reveals_used == 1
        assert grant.last_revealed_at is not None


def test_consumed_read_once_secret_grant_hides_metadata_and_versions():
    fixture = create_linked_vault_grant_fixture(max_reveals=1)
    headers = auth_headers_for_employee_id(fixture["employee_id"], fixture["employee_role"])
    with TestClient(app) as client:
        reveal = client.post(
            f"/vault/secrets/{fixture['secret_id']}/reveal",
            headers=headers,
            json={
                "reason": "Consume read once grant",
                "acknowledged_sensitive_access": True,
            },
        )
        visible = client.get("/vault/secrets", headers=headers)
        versions = client.get(f"/vault/secrets/{fixture['secret_id']}/versions", headers=headers)

    assert reveal.status_code == 200
    assert visible.status_code == 200
    assert all(item["id"] != fixture["secret_id"] for item in visible.json())
    assert versions.status_code == 404


def test_expired_and_linked_inactive_secret_grants_hide_metadata_and_versions():
    expired = create_linked_vault_grant_fixture(
        secret_grant_expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)
    )
    linked_inactive = create_linked_vault_grant_fixture()
    with SessionLocal() as db:
        access_grant = db.get(AccessGrant, linked_inactive["access_grant_id"])
        assert access_grant is not None
        access_grant.status = GrantStatus.REVOKED.value
        db.commit()

    for fixture in (expired, linked_inactive):
        headers = auth_headers_for_employee_id(fixture["employee_id"], fixture["employee_role"])
        with TestClient(app) as client:
            visible = client.get("/vault/secrets", headers=headers)
            versions = client.get(f"/vault/secrets/{fixture['secret_id']}/versions", headers=headers)

        assert visible.status_code == 200
        assert all(item["id"] != fixture["secret_id"] for item in visible.json())
        assert versions.status_code == 404


def test_vault_rotation_creates_metadata_version_without_plaintext_leaks():
    old_value = f"old-rotate-{uuid4().hex}"
    new_value = f"new-rotate-{uuid4().hex}"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        service = find_service(client, admin_headers, "Stripe")
        created = client.post(
            "/vault/secrets",
            headers=admin_headers,
            json={
                "service_id": service["id"],
                "name": f"Rotation test secret {uuid4().hex}",
                "kind": "api_key",
                "value": old_value,
                "rotation_interval_days": 30,
            },
        )
        assert created.status_code == 200
        secret = created.json()
        rotated = client.post(
            f"/vault/secrets/{secret['id']}/rotate",
            headers=admin_headers,
            json={
                "value": new_value,
                "reason": "Scheduled credential rotation",
                "rotation_due_at": None,
            },
        )
        versions = client.get(f"/vault/secrets/{secret['id']}/versions", headers=admin_headers)

    assert rotated.status_code == 200
    assert versions.status_code == 200
    rotated_payload = rotated.json()
    assert rotated_payload["current_version"] == secret["current_version"] + 1
    assert rotated_payload["last_rotated_at"] is not None
    serialized = json.dumps({"rotated": rotated_payload, "versions": versions.json()}, default=str)
    assert old_value not in serialized
    assert new_value not in serialized
    assert "encrypted_value" not in serialized
    assert "value" not in rotated_payload

    with SessionLocal() as db:
        record = db.get(SecretRecord, secret["id"])
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert record is not None
        assert admin is not None
        assert record.current_version == 2
        assert record.encrypted_value not in {old_value, new_value}
        version = db.scalar(
            select(SecretVersion).where(
                SecretVersion.secret_id == record.id,
                SecretVersion.version_number == 2,
            )
        )
        assert version is not None
        assert version.rotation_reason == "Scheduled credential rotation"
        assert version.created_by_id == admin.id
        assert version.encrypted_value not in {old_value, new_value}


def test_vault_rotate_rejects_whitespace_reason_without_updating_secret():
    old_value = f"old-rotate-{uuid4().hex}"
    new_value = f"new-rotate-{uuid4().hex}"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        service = find_service(client, admin_headers, "Stripe")
        created = client.post(
            "/vault/secrets",
            headers=admin_headers,
            json={
                "service_id": service["id"],
                "name": f"Whitespace rotation test secret {uuid4().hex}",
                "kind": "api_key",
                "value": old_value,
            },
        )
        assert created.status_code == 200
        secret = created.json()
        rotated = client.post(
            f"/vault/secrets/{secret['id']}/rotate",
            headers=admin_headers,
            json={
                "value": new_value,
                "reason": "        ",
            },
        )

    assert rotated.status_code == 422
    assert new_value not in rotated.text
    with SessionLocal() as db:
        record = db.get(SecretRecord, secret["id"])
        assert record is not None
        assert record.current_version == 1
        assert (
            db.scalar(
                select(SecretVersion).where(
                    SecretVersion.secret_id == record.id,
                    SecretVersion.version_number == 2,
                )
            )
            is None
        )


def test_vault_reveal_audit_metadata_has_sanitized_context_without_secret_payloads():
    fixture = create_linked_vault_grant_fixture()
    headers = auth_headers_for_employee_id(fixture["employee_id"], fixture["employee_role"])
    reason = "Audit context validation"
    with TestClient(app) as client:
        reveal = client.post(
            f"/vault/secrets/{fixture['secret_id']}/reveal",
            headers=headers,
            json={"reason": reason, "acknowledged_sensitive_access": True},
        )
        assert reveal.status_code == 200
        plaintext = reveal.json()["value"]
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        audit_list = client.get(
            "/audit-events",
            headers=auditor_headers,
            params={"action": "vault.secret_revealed", "entity_id": fixture["secret_id"]},
        )
        audit_export = client.get(
            "/audit-events/export",
            headers=auditor_headers,
            params={"format": "json", "action": "vault.secret_revealed", "entity_id": fixture["secret_id"]},
        )

    assert audit_list.status_code == 200
    assert audit_export.status_code == 200
    with SessionLocal() as db:
        record = db.get(SecretRecord, fixture["secret_id"])
        event = db.scalar(
            select(AuditEvent)
            .where(
                AuditEvent.action == "vault.secret_revealed",
                AuditEvent.entity_id == fixture["secret_id"],
            )
            .order_by(AuditEvent.created_at.desc())
        )
        assert record is not None
        assert event is not None
        metadata = event.event_metadata

    assert metadata["reason"] == reason
    assert metadata["service_id"] == fixture["service_id"]
    assert metadata["version_number"] == 1
    assert metadata["grant_id"] == fixture["secret_grant_id"]
    assert metadata["access_grant_id"] == fixture["access_grant_id"]
    assert metadata["read_once_consumed"] is False
    assert "secret_id" not in metadata
    assert "value" not in metadata
    assert "encrypted_value" not in metadata
    serialized = json.dumps({"list": audit_list.json(), "export": audit_export.json()}, default=str)
    assert plaintext not in serialized
    assert record.encrypted_value not in serialized
    assert "provisioning_config" not in serialized


def test_startup_migration_adds_secret_record_last_revealed_at_to_legacy_schema(tmp_path):
    legacy_db = tmp_path / "legacy-secret-record-last-revealed.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE secret_records (
                    id VARCHAR(32) PRIMARY KEY,
                    service_id VARCHAR(32) NOT NULL,
                    owner_id VARCHAR(32) NOT NULL,
                    name VARCHAR(160) NOT NULL,
                    kind VARCHAR(40) NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    masked_hint VARCHAR(80) NOT NULL,
                    key_version VARCHAR(40) NOT NULL,
                    current_version INTEGER,
                    rotation_due_at DATETIME,
                    rotation_required_at DATETIME,
                    rotation_required_reason TEXT NOT NULL DEFAULT '',
                    last_rotated_at DATETIME,
                    force_rotation_after_reveal BOOLEAN,
                    rotation_interval_days INTEGER,
                    created_at DATETIME NOT NULL
                )
                """
            )
        )

    run_startup_migrations(legacy_engine, LegacySession)
    run_startup_migrations(legacy_engine, LegacySession)

    inspector = inspect(legacy_engine)
    secret_columns = {column["name"] for column in inspector.get_columns("secret_records")}
    assert "last_revealed_at" in secret_columns


def test_startup_migration_backfills_secret_versions_idempotently(tmp_path):
    clean_db = tmp_path / "clean-vault-maturity.db"
    clean_engine = create_engine(f"sqlite+pysqlite:///{clean_db}")
    CleanSession = sessionmaker(
        bind=clean_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(clean_engine)
    with CleanSession() as db:
        owner = Employee(
            full_name="Vault Migration Owner",
            email=f"vault-migration-{uuid4().hex}@accesshub.local",
            title="Owner",
            role=UserRole.SECURITY_ADMIN.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(owner)
        db.flush()
        service = Service(
            name=f"Vault Migration Service {uuid4().hex}",
            category="Finance",
            description="Migration fixture.",
            criticality="medium",
            connector_type="manual",
            provisioning_type=ProvisioningType.MANUAL.value,
            provisioning_config={},
            requires_approval=True,
            contains_secrets=True,
            owner_id=owner.id,
        )
        db.add(service)
        db.flush()
        secret = SecretRecord(
            service_id=service.id,
            owner_id=owner.id,
            name=f"Legacy vault secret {uuid4().hex}",
            kind="api_key",
            encrypted_value="legacy-ciphertext",
            masked_hint="leg...ext",
            key_version="v1",
            current_version=1,
        )
        db.add(secret)
        db.flush()
        grant = SecretAccessGrant(secret_id=secret.id, employee_id=owner.id, granted_by_id=owner.id)
        db.add(grant)
        db.commit()
        secret_id = secret.id
        grant_id = grant.id

    with CleanSession() as db:
        assert db.scalar(select(SecretVersion).where(SecretVersion.secret_id == secret_id)) is None

    run_startup_migrations(clean_engine, CleanSession)
    run_startup_migrations(clean_engine, CleanSession)

    inspector = inspect(clean_engine)
    secret_columns = {column["name"] for column in inspector.get_columns("secret_records")}
    grant_columns = {column["name"] for column in inspector.get_columns("secret_access_grants")}
    assert {
        "current_version",
        "rotation_required_at",
        "rotation_required_reason",
        "last_rotated_at",
        "force_rotation_after_reveal",
        "rotation_interval_days",
        "last_revealed_at",
    }.issubset(secret_columns)
    assert {
        "access_grant_id",
        "expires_at",
        "max_reveals",
        "reveals_used",
        "last_revealed_at",
    }.issubset(grant_columns)
    with CleanSession() as db:
        record = db.get(SecretRecord, secret_id)
        grant = db.get(SecretAccessGrant, grant_id)
        versions = list(db.scalars(select(SecretVersion).where(SecretVersion.secret_id == secret_id)))
        assert record is not None
        assert grant is not None
        assert record.current_version == 1
        assert record.rotation_required_reason == ""
        assert record.force_rotation_after_reveal is False
        assert grant.reveals_used == 0
        assert len(versions) == 1
        assert versions[0].version_number == 1
        assert versions[0].encrypted_value == "legacy-ciphertext"


@pytest.mark.parametrize(
    ("service_name", "level_name"),
    [
        ("Google Workspace", "User"),
        ("Stripe", "Read-only"),
    ],
)
def test_auto_completed_provisioning_run_emits_job_run_audit_event(
    service_name: str,
    level_name: str,
):
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            service_name,
            level_name,
            "Auto-completed provisioning should still record a run event.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])

        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)

    assert run.status_code == 200
    assert run.json()["status"] == ProvisioningStatus.COMPLETED.value
    with SessionLocal() as db:
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "provisioning.job_run",
                AuditEvent.entity_id == job["id"],
            )
        )
        assert audit_event is not None
        assert audit_event.event_metadata["request_id"] == request["id"]
        assert audit_event.event_metadata["auto_complete"] is True


def test_duplicate_active_grant_blocks_job_success():
    employee = seed_employee("employee@accesshub.local")
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        service = find_service(client, admin_headers, "Google Workspace")
        level = next(item for item in service["access_levels"] if item["name"] == "User")
        created = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee.id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Duplicate active grant should not be provisioned.",
            },
        )
        assert created.status_code == 200
        approved = client.post(
            f"/access-requests/{created.json()['id']}/approve",
            headers=admin_headers,
            json={"note": "Approved to test duplicate guard"},
        )
        assert approved.status_code == 200
        job = find_job_for_request(client, admin_headers, created.json()["id"])

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)

    assert completed.status_code == 409
    assert run.status_code == 409
    with SessionLocal() as db:
        job_record = db.get(ProvisioningJob, job["id"])
        assert job_record is not None
        assert job_record.status != ProvisioningStatus.COMPLETED.value


def test_active_grant_unique_index_blocks_duplicate_insert():
    employee = seed_employee("employee@accesshub.local")
    with TestClient(app) as client:
        headers = auth_headers(client)
        service = find_service(client, headers, "Google Workspace")
        level = next(item for item in service["access_levels"] if item["name"] == "User")

    with SessionLocal() as db:
        indexes = db.execute(text("PRAGMA index_list('access_grants')")).mappings().all()
        assert any(index["name"] == ACTIVE_GRANT_INDEX_NAME and index["unique"] for index in indexes)
        db.add(
            AccessGrant(
                employee_id=employee.id,
                service_id=service["id"],
                access_level_id=level["id"],
                status=GrantStatus.ACTIVE.value,
                reason="Duplicate insert should hit the database invariant.",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_pending_revocation_grant_blocks_duplicate_active_insert_and_provisioning():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        assert admin is not None
        assert figma is not None
        viewer = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        assert viewer is not None
        pending_grant = AccessGrant(
            employee_id=employee.id,
            service_id=figma.id,
            access_level_id=viewer.id,
            granted_by_id=admin.id,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Expired access awaiting revocation.",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            expiration_processed_at=datetime.now(timezone.utc) - timedelta(hours=1),
        )
        db.add(pending_grant)
        db.commit()

        db.add(
            AccessGrant(
                employee_id=employee.id,
                service_id=figma.id,
                access_level_id=viewer.id,
                granted_by_id=admin.id,
                status=GrantStatus.ACTIVE.value,
                reason="Active duplicate should be blocked.",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

    with TestClient(app) as client:
        requester_headers = auth_headers(client, "hr@accesshub.local")
        admin_headers = auth_headers(client)
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Viewer",
            "Pending revocation access should block reprovisioning.",
        )
        job = find_job_for_request(client, admin_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert run.status_code == 200
    assert completed.status_code == 409
    assert completed.json()["detail"] == "Active grant already exists"


def test_active_grant_integrity_error_returns_409(monkeypatch: pytest.MonkeyPatch):
    original_guard = provisioning_module.ensure_no_active_grant

    def insert_racing_grant(db, job):
        original_guard(db, job)
        access_request = job.access_request
        db.add(
            AccessGrant(
                employee_id=access_request.employee_id,
                service_id=access_request.service_id,
                access_level_id=access_request.access_level_id,
                granted_by_id=access_request.decided_by_id,
                status=GrantStatus.ACTIVE.value,
                reason="Simulated concurrent grant.",
            )
        )
        db.flush()

    monkeypatch.setattr(provisioning_module, "ensure_no_active_grant", insert_racing_grant)

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Race should return a conflict instead of a server error.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200

        completed = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert completed.status_code == 409
    assert completed.json()["detail"] == "Active grant already exists"
    assert not active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_create_access_request_blocks_non_active_target_employee():
    email = f"request-inactive-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        employee = Employee(
            full_name="Inactive Request Target",
            email=email,
            title="Former Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.OFFBOARDING.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(employee)
        db.commit()
        employee_id = employee.id

    with TestClient(app) as client:
        headers = auth_headers(client)
        service = find_service(client, headers, "Google Workspace")
        level = next(item for item in service["access_levels"] if item["name"] == "User")

        response = client.post(
            "/access-requests",
            headers=headers,
            json={
                "employee_id": employee_id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Inactive users should not receive new requests.",
            },
        )

    assert response.status_code == 409


def test_approve_access_request_blocks_non_active_target_but_reject_still_works():
    email = f"approve-inactive-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        employee = Employee(
            full_name="Approve Inactive Target",
            email=email,
            title="Former Engineer",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(employee)
        db.commit()
        employee_id = employee.id

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        service = find_service(client, admin_headers, "Google Workspace")
        level = next(item for item in service["access_levels"] if item["name"] == "User")
        created = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee_id,
                "service_id": service["id"],
                "access_level_id": level["id"],
                "justification": "Request should be blocked once target is inactive.",
            },
        )
        assert created.status_code == 200
        request_id = created.json()["id"]

        with SessionLocal() as db:
            target = db.get(Employee, employee_id)
            assert target is not None
            target.status = EmployeeStatus.OFFBOARDING.value
            db.commit()

        approved = client.post(
            f"/access-requests/{request_id}/approve",
            headers=admin_headers,
            json={"note": "Approval should be blocked"},
        )
        rejected = client.post(
            f"/access-requests/{request_id}/reject",
            headers=admin_headers,
            json={"note": "Reject after offboarding"},
        )

    assert approved.status_code == 409
    assert rejected.status_code == 200
    assert rejected.json()["status"] == RequestStatus.REJECTED.value


def test_non_active_target_blocks_job_run_and_complete():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        run_target = create_test_employee()
        run_request = create_access_request_for_level(
            client,
            requester_headers,
            run_target.id,
            "Google Workspace",
            "User",
            "Run should be blocked once target is inactive.",
        )
        approve_access_request(client, admin_headers, run_request["id"])
        run_job = find_job_for_request(client, admin_headers, run_request["id"])

        complete_target = create_test_employee()
        complete_request = create_access_request_for_level(
            client,
            requester_headers,
            complete_target.id,
            "Figma",
            "Editor",
            "Completion should be blocked once target is inactive.",
        )
        approve_access_request(client, admin_headers, complete_request["id"])
        complete_job = find_job_for_request(client, admin_headers, complete_request["id"])
        first_run = client.post(f"/provisioning-jobs/{complete_job['id']}/run", headers=admin_headers)
        assert first_run.status_code == 200
        assert first_run.json()["status"] == ProvisioningStatus.WAITING_MANUAL.value

        with SessionLocal() as db:
            inactive_run_target = db.get(Employee, run_target.id)
            inactive_complete_target = db.get(Employee, complete_target.id)
            assert inactive_run_target is not None
            assert inactive_complete_target is not None
            inactive_run_target.status = EmployeeStatus.OFFBOARDING.value
            inactive_complete_target.status = EmployeeStatus.OFFBOARDING.value
            db.commit()

        run_response = client.post(f"/provisioning-jobs/{run_job['id']}/run", headers=admin_headers)
        complete_response = client.post(
            f"/provisioning-jobs/{complete_job['id']}/complete",
            headers=admin_headers,
        )

    assert run_response.status_code == 409
    assert complete_response.status_code == 409
    assert not active_grant_exists(
        run_target.id,
        run_request["service"]["id"],
        run_request["access_level"]["id"],
    )
    assert not active_grant_exists(
        complete_target.id,
        complete_request["service"]["id"],
        complete_request["access_level"]["id"],
    )


def test_vault_reveal_is_audited_and_ciphertext_is_not_plaintext():
    with TestClient(app) as client:
        headers = auth_headers(client)
        secret = client.get("/vault/secrets", headers=headers).json()[0]
        response = client.post(
            f"/vault/secrets/{secret['id']}/reveal",
            headers=headers,
            json={
                "reason": "Incident response validation",
                "acknowledged_sensitive_access": True,
            },
        )
        assert response.status_code == 200
        plaintext = response.json()["value"]

    with SessionLocal() as db:
        record = db.get(SecretRecord, secret["id"])
        assert record is not None
        assert record.encrypted_value != plaintext
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "vault.secret_revealed",
                AuditEvent.entity_id == secret["id"],
            )
        )
        assert audit_event is not None
        assert audit_event.event_metadata["reason"] == "Incident response validation"


def test_vault_reveal_returns_clear_error_when_secret_key_mismatches():
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Release automation token"))
        assert admin is not None
        assert secret is not None
        broken = SecretRecord(
            service_id=secret.service_id,
            owner_id=admin.id,
            name=f"Broken encrypted secret {uuid4().hex}",
            kind="token",
            encrypted_value="not-a-fernet-token",
            masked_hint="bad...oken",
        )
        db.add(broken)
        db.flush()
        db.add(
            SecretAccessGrant(
                secret_id=broken.id,
                employee_id=admin.id,
                granted_by_id=admin.id,
            )
        )
        db.commit()
        secret_id = broken.id

    try:
        with TestClient(app) as client:
            headers = auth_headers(client)
            response = client.post(
                f"/vault/secrets/{secret_id}/reveal",
                headers=headers,
                json={
                    "reason": "Validate mismatch handling",
                    "acknowledged_sensitive_access": True,
                },
            )

        assert response.status_code == 409
        assert "current vault key" in response.json()["detail"]
    finally:
        with SessionLocal() as db:
            record = db.get(SecretRecord, secret_id)
            if record is not None:
                db.delete(record)
                db.commit()


def test_demo_seed_repairs_known_demo_secret_after_vault_key_mismatch():
    with SessionLocal() as db:
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Release automation token"))
        assert secret is not None
        secret.encrypted_value = "not-a-fernet-token"
        db.commit()

    with SessionLocal() as db:
        seed_database(db)

    with TestClient(app) as client:
        headers = auth_headers(client)
        secret = next(
            item
            for item in client.get("/vault/secrets", headers=headers).json()
            if item["name"] == "Release automation token"
        )
        response = client.post(
            f"/vault/secrets/{secret['id']}/reveal",
            headers=headers,
            json={
                "reason": "Validate demo seed repair",
                "acknowledged_sensitive_access": True,
            },
        )

    assert response.status_code == 200
    assert response.json()["value"] == "ghp_demo_release_token_9xL2"


def test_offboarding_revokes_vault_access_grants():
    email = f"vault-offboarding-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Release automation token"))
        assert admin is not None
        assert secret is not None
        employee = Employee(
            full_name="Vault Offboarding User",
            email=email,
            title="Temporary Contractor",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(employee)
        db.flush()
        db.add(SecretAccessGrant(secret_id=secret.id, employee_id=employee.id, granted_by_id=admin.id))
        db.commit()
        employee_id = employee.id
        secret_id = secret.id

    with TestClient(app) as client:
        headers = auth_headers(client, "hr@accesshub.local")
        response = client.post("/lifecycle/offboarding", headers=headers, json={"employee_id": employee_id})

    assert response.status_code == 200
    with SessionLocal() as db:
        remaining_grant = db.scalar(
            select(SecretAccessGrant).where(
                SecretAccessGrant.secret_id == secret_id,
                SecretAccessGrant.employee_id == employee_id,
            )
        )
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "vault.secret_access_revoked",
                AuditEvent.entity_id == secret_id,
            )
        )
        assert remaining_grant is None
        assert audit_event is not None


def test_offboarding_revokes_pending_revocation_grants():
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        figma = db.scalar(select(Service).where(Service.name == "Figma"))
        assert admin is not None
        assert figma is not None
        viewer = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == figma.id, AccessLevel.name == "Viewer")
        )
        assert viewer is not None
        grant = AccessGrant(
            employee_id=employee.id,
            service_id=figma.id,
            access_level_id=viewer.id,
            granted_by_id=admin.id,
            status=GrantStatus.PENDING_REVOCATION.value,
            reason="Pending revocation should be finished by offboarding.",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            expiration_processed_at=datetime.now(timezone.utc) - timedelta(hours=4),
        )
        db.add(grant)
        db.commit()
        grant_id = grant.id

    with TestClient(app) as client:
        hr_headers = auth_headers(client, "hr@accesshub.local")
        hr_id = client.get("/auth/me", headers=hr_headers).json()["id"]
        response = client.post("/lifecycle/offboarding", headers=hr_headers, json={"employee_id": employee.id})

    assert response.status_code == 200
    with SessionLocal() as db:
        grant = db.get(AccessGrant, grant_id)
        assert grant is not None
        assert grant.status == GrantStatus.REVOKED.value
        assert grant.revoked_at is not None
        assert grant.revoked_by_id == hr_id
        assert "offboarding" in grant.revocation_reason


def test_offboarding_completes_open_revocation_requests_and_cancels_revoke_tasks():
    fixture = create_revocation_fixture(ProvisioningType.MANUAL.value)
    manager = fixture["manager"]
    owner = fixture["owner"]
    employee = fixture["employee"]
    grant = fixture["grant"]
    with TestClient(app) as client:
        manager_headers = auth_headers_for_employee(manager)
        owner_headers = auth_headers_for_employee(owner)
        hr_headers = auth_headers(client, "hr@accesshub.local")
        created = client.post(
            "/access-revocation-requests",
            headers=manager_headers,
            json={
                "grant_id": grant.id,
                "reason_code": AccessRevocationReasonCode.MANAGER_REQUEST.value,
            },
        )
        approved = client.post(
            f"/access-revocation-requests/{created.json()['id']}/approve",
            headers=owner_headers,
            json={"note": "Owner approves before offboarding."},
        )
        offboarding = client.post(
            "/lifecycle/offboarding",
            headers=hr_headers,
            json={"employee_id": employee.id},
        )

    assert approved.status_code == 200
    assert offboarding.status_code == 200
    with SessionLocal() as db:
        stored_request = db.get(AccessRevocationRequest, created.json()["id"])
        stored_grant = db.get(AccessGrant, grant.id)
        tasks = list(
            db.scalars(
                select(ManualTask).where(
                    ManualTask.access_grant_id == grant.id,
                    ManualTask.task_type == ManualTaskType.REVOKE_ACCESS.value,
                )
            )
        )
        assert stored_request is not None
        assert stored_request.status == AccessRevocationRequestStatus.COMPLETED.value
        assert stored_request.evidence_note
        assert stored_grant is not None
        assert stored_grant.status == GrantStatus.REVOKED.value
        assert tasks
        assert {task.status for task in tasks} == {ManualTaskStatus.CANCELED.value}


def test_offboarding_cancels_open_provisioning_jobs():
    employee = create_test_employee()
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        hr_headers = auth_headers(client, "hr@accesshub.local")
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Offboarding should cancel the open provisioning job.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200
        assert run.json()["status"] == ProvisioningStatus.WAITING_MANUAL.value

        offboarding = client.post("/lifecycle/offboarding", headers=hr_headers, json={"employee_id": employee.id})
        retry_run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        retry_complete = client.post(f"/provisioning-jobs/{job['id']}/complete", headers=admin_headers)

    assert offboarding.status_code == 200
    assert retry_run.status_code == 409
    assert retry_complete.status_code == 409
    with SessionLocal() as db:
        job_record = db.get(ProvisioningJob, job["id"])
        request_record = db.get(AccessRequest, request["id"])
        assert job_record is not None
        assert request_record is not None
        assert job_record.status == ProvisioningStatus.CANCELED.value
        assert request_record.status == RequestStatus.REJECTED.value
    assert not active_grant_exists(employee.id, request["service"]["id"], request["access_level"]["id"])


def test_offboarding_emits_started_completed_and_canceled_job_notifications():
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        hr_headers = auth_headers(client, "hr@accesshub.local")
        employee = create_test_employee()
        request = create_access_request_for_level(
            client,
            requester_headers,
            employee.id,
            "Figma",
            "Editor",
            "Offboarding notifications should include canceled provisioning.",
        )
        approve_access_request(client, admin_headers, request["id"])
        job = find_job_for_request(client, admin_headers, request["id"])
        run = client.post(f"/provisioning-jobs/{job['id']}/run", headers=admin_headers)
        assert run.status_code == 200

        offboarding = client.post(
            "/lifecycle/offboarding",
            headers=hr_headers,
            json={"employee_id": employee.id},
        )
        plan_id = offboarding.json()["id"]
        completed = client.post(f"/lifecycle/plans/{plan_id}/complete", headers=hr_headers)

    assert offboarding.status_code == 200
    assert completed.status_code == 200
    assert notifications_for(
        entity_id=plan_id,
        event_type="lifecycle.offboarding_started",
    )
    assert notifications_for(
        entity_id=plan_id,
        event_type="lifecycle.offboarding_completed",
    )
    assert notifications_for(
        entity_id=job["id"],
        event_type="provisioning.canceled_offboarding",
    )


def test_offboarding_rejects_pending_and_approved_access_requests():
    email = f"request-offboarding-{uuid4().hex}@accesshub.local"
    with SessionLocal() as db:
        employee = Employee(
            full_name="Request Offboarding User",
            email=email,
            title="Temporary Contractor",
            role=UserRole.EMPLOYEE.value,
            status=EmployeeStatus.ACTIVE.value,
            password_hash=hash_password("demo12345"),
        )
        db.add(employee)
        db.commit()
        employee_id = employee.id

    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        requester_headers = auth_headers(client, "hr@accesshub.local")
        hr_headers = auth_headers(client, "hr@accesshub.local")
        hr_id = client.get("/auth/me", headers=hr_headers).json()["id"]
        google = find_service(client, admin_headers, "Google Workspace")
        google_user = next(item for item in google["access_levels"] if item["name"] == "User")
        github = find_service(client, admin_headers, "GitHub")
        github_read = next(item for item in github["access_levels"] if item["name"] == "Read")
        pending = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee_id,
                "service_id": google["id"],
                "access_level_id": google_user["id"],
                "justification": "Pending request should be rejected by offboarding.",
            },
        )
        assert pending.status_code == 200
        approved = client.post(
            "/access-requests",
            headers=requester_headers,
            json={
                "employee_id": employee_id,
                "service_id": github["id"],
                "access_level_id": github_read["id"],
                "justification": "Approved request should be rejected by offboarding.",
            },
        )
        assert approved.status_code == 200
        approve_response = client.post(
            f"/access-requests/{approved.json()['id']}/approve",
            headers=admin_headers,
            json={"note": "Approved before offboarding"},
        )
        assert approve_response.status_code == 200

        response = client.post("/lifecycle/offboarding", headers=hr_headers, json={"employee_id": employee_id})

    assert response.status_code == 200
    request_ids = {pending.json()["id"], approved.json()["id"]}
    with SessionLocal() as db:
        requests = list(db.scalars(select(AccessRequest).where(AccessRequest.id.in_(request_ids))))
        assert len(requests) == 2
        assert {request.status for request in requests} == {RequestStatus.REJECTED.value}
        assert all("offboarding" in request.decision_note for request in requests)
        assert all(request.decided_by_id == hr_id for request in requests)
        assert all(request.decided_at is not None for request in requests)
        audit_event = db.scalar(
            select(AuditEvent)
            .where(
                AuditEvent.action == "lifecycle.offboarding_started",
                AuditEvent.entity_id == employee_id,
            )
            .order_by(AuditEvent.created_at.desc())
        )
        assert audit_event is not None
        assert "rejected 2 access requests" in audit_event.summary


def test_audit_sanitizer_drops_nested_sensitive_keys_and_truncates_values():
    long_value = "x" * 420
    sanitized = sanitize_metadata(
        {
            "safe": {
                "long_text": long_value,
                "items": list(range(12)),
                "nested": {
                    "apiKey": "raw-api-key-value",
                    "clientSecret": "client-secret-value",
                    "accessToken": "raw-access-token",
                    "refreshToken": "raw-refresh-token",
                    "plainText": "plain-text-value",
                    "encryptedValue": "encrypted-value",
                    "credential.value": "credential-value",
                    "authorization": "Bearer raw-token",
                    "kept": "visible",
                },
            },
            "provisioningConfig": {"secret_ids": ["must-not-leak"]},
            "cookie": "session-cookie",
        }
    )

    serialized = json.dumps(sanitized, sort_keys=True)
    assert "raw-api-key-value" not in serialized
    assert "client-secret-value" not in serialized
    assert "raw-access-token" not in serialized
    assert "raw-refresh-token" not in serialized
    assert "plain-text-value" not in serialized
    assert "encrypted-value" not in serialized
    assert "credential-value" not in serialized
    assert "Bearer raw-token" not in serialized
    assert "must-not-leak" not in serialized
    assert "session-cookie" not in serialized
    assert sanitized["safe"]["nested"] == {"kept": "visible"}
    assert len(sanitized["safe"]["long_text"]) == 300
    assert sanitized["safe"]["items"][-1] == "[truncated]"


def test_audit_stores_sanitized_metadata():
    ensure_app_started()
    entity_id = f"sanitize-{uuid4().hex}"
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        event = audit(
            db,
            admin,
            "audit.sanitized_metadata_test",
            "test",
            entity_id,
            "Audit metadata sanitizer test",
            {
                "safe": "kept",
                "nested": {
                    "refreshToken": "refresh-token-value",
                    "clientSecret": "client-secret-value",
                    "credential": "credential-value",
                },
            },
            category="system",
        )
        event_id = event.id
        db.commit()

    with SessionLocal() as db:
        stored = db.get(AuditEvent, event_id)
        assert stored is not None
        assert stored.event_metadata == {"safe": "kept", "nested": {}}
        assert stored.category == "system"
        assert stored.event_hash


def test_audit_chain_index_retries_collision_and_remains_valid(monkeypatch: pytest.MonkeyPatch):
    ensure_app_started()
    action_prefix = f"audit.chain_retry.{uuid4().hex}"
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        first = audit(
            db,
            admin,
            f"{action_prefix}.first",
            "test",
            f"chain-{uuid4().hex}",
            "Audit chain first event",
            category="system",
        )
        assert first.chain_index is not None
        stale_position = (first.chain_index - 1, first.previous_hash)
        original_next_chain_position = audit_module.next_chain_position
        calls = {"count": 0}

        def stale_once(session, *, lock=False):
            if calls["count"] == 0:
                calls["count"] += 1
                return stale_position
            return original_next_chain_position(session, lock=lock)

        monkeypatch.setattr(audit_module, "next_chain_position", stale_once)
        second = audit(
            db,
            admin,
            f"{action_prefix}.second",
            "test",
            f"chain-{uuid4().hex}",
            "Audit chain retried event",
            category="system",
        )
        rapid_events = [
            audit(
                db,
                admin,
                f"{action_prefix}.rapid",
                "test",
                f"chain-{uuid4().hex}",
                "Audit chain rapid event",
                category="system",
            )
            for _ in range(6)
        ]
        event_ids = [first.id, second.id, *(event.id for event in rapid_events)]
        db.commit()

    assert calls["count"] == 1
    with SessionLocal() as db:
        events = list(
            db.scalars(
                select(AuditEvent)
                .where(AuditEvent.id.in_(event_ids))
                .order_by(AuditEvent.chain_index.asc())
            )
        )
        chain_indexes = [event.chain_index for event in events]
        assert len(chain_indexes) == len(set(chain_indexes))

        all_events = list(
            db.scalars(
                select(AuditEvent).order_by(
                    AuditEvent.chain_index.asc(),
                    AuditEvent.created_at.asc(),
                    AuditEvent.id.asc(),
                )
            )
        )
        assert verify_audit_events(all_events).valid is True


def test_audit_filters_by_actor_action_category_entity_date_and_correlation():
    ensure_app_started()
    entity_id = f"filter-{uuid4().hex}"
    correlation_id = f"corr-{uuid4().hex}"
    action = f"audit.filter_test.{uuid4().hex}"
    token = set_audit_request_context(
        AuditRequestContext(
            correlation_id=correlation_id,
            idempotency_key="filter-test-idempotency",
            request_method="POST",
            request_path="/tests/audit-filter",
            client_ip="127.0.0.1",
        )
    )
    try:
        with SessionLocal() as db:
            admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
            assert admin is not None
            event = audit(
                db,
                admin,
                action,
                "test_entity",
                entity_id,
                "Audit filter test event",
                {"safe": "metadata"},
                category="test_category",
            )
            event_id = event.id
            actor_id = admin.id
            created_from = (event.created_at - timedelta(minutes=1)).isoformat()
            created_to = (event.created_at + timedelta(minutes=1)).isoformat()
            db.commit()
    finally:
        reset_audit_request_context(token)

    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        response = client.get(
            "/audit-events",
            headers=auditor_headers,
            params={
                "actor_id": actor_id,
                "action": action,
                "action_prefix": "audit.filter_test.",
                "category": "test_category",
                "entity_type": "test_entity",
                "entity_id": entity_id,
                "correlation_id": correlation_id,
                "created_from": created_from,
                "created_to": created_to,
            },
        )

    assert response.status_code == 200
    events = response.json()
    assert [event["id"] for event in events] == [event_id]
    assert events[0]["correlation_id"] == correlation_id
    assert events[0]["idempotency_key"] == "filter-test-idempotency"


def test_audit_endpoints_are_admin_or_auditor_only():
    with TestClient(app) as client:
        employee_headers = auth_headers(client, "employee@accesshub.local")
        auditor_headers = auth_headers(client, "auditor@accesshub.local")

        employee_list = client.get("/audit-events", headers=employee_headers)
        employee_export = client.get("/audit-events/export?format=csv", headers=employee_headers)
        employee_integrity = client.get("/audit-events/integrity", headers=employee_headers)
        auditor_list = client.get("/audit-events?limit=5", headers=auditor_headers)
        auditor_export = client.get("/audit-events/export?format=json&limit=5", headers=auditor_headers)
        auditor_integrity = client.get("/audit-events/integrity", headers=auditor_headers)

    assert employee_list.status_code == 403
    assert employee_export.status_code == 403
    assert employee_integrity.status_code == 403
    assert auditor_list.status_code == 200
    assert auditor_export.status_code == 200
    assert auditor_integrity.status_code == 200
    assert "valid" in auditor_integrity.json()


def test_audit_export_csv_and_json_do_not_leak_sensitive_metadata():
    ensure_app_started()
    action = f"audit.export_sanitized.{uuid4().hex}"
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        audit(
            db,
            admin,
            action,
            "test",
            f"export-{uuid4().hex}",
            "Audit export sanitizer test",
            {
                "safe": "visible",
                "apiKey": "raw-api-key-value",
                "provisioningConfig": {"secret_ids": ["secret-id-value"]},
                "nested": {"accessToken": "raw-access-token"},
            },
            category="system",
        )
        db.commit()

    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        json_export = client.get(
            "/audit-events/export",
            headers=auditor_headers,
            params={"format": "json", "action": action},
        )
        csv_export = client.get(
            "/audit-events/export",
            headers=auditor_headers,
            params={"format": "csv", "action": action},
        )

    assert json_export.status_code == 200
    assert csv_export.status_code == 200
    serialized = json.dumps(json_export.json(), sort_keys=True) + csv_export.text
    assert "visible" in serialized
    assert "raw-api-key-value" not in serialized
    assert "secret-id-value" not in serialized
    assert "raw-access-token" not in serialized
    assert "provisioningConfig" not in serialized
    assert "accessToken" not in serialized


def test_audit_list_sanitizes_without_mutating_orm_entities(tmp_path):
    local_engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'audit-read.db'}")
    Base.metadata.create_all(local_engine)
    LocalSession = sessionmaker(
        bind=local_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    action = f"audit.read_sanitize.{uuid4().hex}"
    with LocalSession() as db:
        db.add(
            AuditEvent(
                id=uuid4().hex,
                action=action,
                category="system",
                entity_type="test",
                entity_id=f"read-{uuid4().hex}",
                summary="Audit read sanitizer test",
                event_metadata={
                    "safe": "visible",
                    "apiKey": "raw-api-key-value",
                    "nested": {"clientSecret": "client-secret-value", "kept": "ok"},
                },
                created_at=datetime.now(timezone.utc),
                chain_index=1,
                previous_hash=None,
                event_hash="0" * 64,
                hash_algorithm="sha256",
                integrity_version=1,
            )
        )
        db.commit()

    with LocalSession() as db:
        events = audit_router.query_audit_events(db, action=action)
        assert len(events) == 1
        assert events[0].event_metadata == {
            "safe": "visible",
            "apiKey": "raw-api-key-value",
            "nested": {"clientSecret": "client-secret-value", "kept": "ok"},
        }
        row = audit_router.audit_response_row(events[0])
        assert row["event_metadata"] == {"safe": "visible", "nested": {"kept": "ok"}}
        assert list(db.dirty) == []


def test_audit_export_csv_neutralizes_spreadsheet_formulas():
    ensure_app_started()
    action = f"audit.export_formula.{uuid4().hex}"
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        assert admin is not None
        audit(
            db,
            admin,
            action,
            "test",
            f"formula-{uuid4().hex}",
            "=HYPERLINK(\"https://example.invalid\",\"audit\")",
            {
                "safe": "=2+2",
                "nested": ["+cmd", "-cmd", "@cmd", "\tcmd", "\rcmd"],
            },
            category="system",
        )
        db.commit()

    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        response = client.get(
            "/audit-events/export",
            headers=auditor_headers,
            params={"format": "csv", "action": action},
        )

    assert response.status_code == 200
    rows = list(csv.DictReader(StringIO(response.text)))
    assert len(rows) == 1
    row = rows[0]
    assert row["summary"].startswith("'=")
    metadata = json.loads(row["event_metadata"])
    assert metadata["safe"].startswith("'=")
    assert metadata["nested"] == ["'+cmd", "'-cmd", "'@cmd", "'\tcmd", "'\rcmd"]


def test_startup_migration_adds_and_backfills_audit_hash_columns_idempotently(tmp_path):
    legacy_db = tmp_path / "legacy-audit.db"
    legacy_engine = create_engine(f"sqlite+pysqlite:///{legacy_db}")
    LegacySession = sessionmaker(
        bind=legacy_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    created_at = datetime(2024, 1, 1, tzinfo=timezone.utc)
    with legacy_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE audit_events (
                    id VARCHAR(32) PRIMARY KEY,
                    actor_id VARCHAR(32),
                    action VARCHAR(120),
                    entity_type VARCHAR(80),
                    entity_id VARCHAR(80),
                    summary TEXT,
                    event_metadata JSON,
                    created_at DATETIME
                )
                """
            )
        )
        connection.execute(
            text(
                """
                INSERT INTO audit_events (
                    id, actor_id, action, entity_type, entity_id, summary, event_metadata, created_at
                )
                VALUES (
                    'legacy-audit-1', NULL, 'auth.login_success', 'employee', 'legacy-user',
                    'Legacy audit row',
                    '{"safe": true, "api_key": "legacy-api-key"}',
                    :created_at
                )
                """
            ),
            {"created_at": created_at},
        )

    run_startup_migrations(legacy_engine, LegacySession)
    run_startup_migrations(legacy_engine, LegacySession)

    inspector = inspect(legacy_engine)
    columns = {column["name"] for column in inspector.get_columns("audit_events")}
    assert {
        "category",
        "actor_session_id",
        "correlation_id",
        "chain_index",
        "previous_hash",
        "event_hash",
        "hash_algorithm",
        "integrity_version",
    }.issubset(columns)
    with LegacySession() as db:
        event = db.get(AuditEvent, "legacy-audit-1")
        assert event is not None
        assert event.category == "authentication"
        assert event.chain_index == 1
        assert event.previous_hash is None
        assert event.hash_algorithm == "sha256"
        assert event.integrity_version == 1
        assert len(event.event_hash) == 64
        assert event.event_metadata == {"safe": True}

    indexes = {index["name"]: index for index in inspector.get_indexes("audit_events")}
    unique_index = indexes[AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME]
    assert bool(unique_index["unique"]) is True
    assert unique_index["column_names"] == ["chain_index"]
    with legacy_engine.connect() as connection:
        index_sql = connection.execute(
            text(
                """
                SELECT sql
                FROM sqlite_master
                WHERE type = 'index' AND name = :index_name
                """
            ),
            {"index_name": AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME},
        ).scalar_one()
        assert "where chain_index is not null" in " ".join(index_sql.lower().split())
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    """
                    INSERT INTO audit_events (
                        id, actor_id, action, category, entity_type, entity_id, summary,
                        event_metadata, created_at, chain_index, previous_hash, event_hash,
                        hash_algorithm, integrity_version
                    )
                    VALUES (
                        'legacy-audit-duplicate', NULL, 'audit.duplicate', 'system',
                        'test', 'duplicate', 'Duplicate chain index', '{}', :created_at,
                        1, NULL, :event_hash, 'sha256', 1
                    )
                    """
                ),
            {"created_at": created_at, "event_hash": "f" * 64},
        )


def test_audit_chain_index_migration_rejects_named_non_partial_unique_index(tmp_path):
    local_engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'wrong-audit-index.db'}")
    with local_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE audit_events (
                    id VARCHAR(32) PRIMARY KEY,
                    chain_index INTEGER
                )
                """
            )
        )
        connection.execute(
            text(
                f"""
                CREATE UNIQUE INDEX {AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME}
                ON audit_events (chain_index)
                """
            )
        )

        with pytest.raises(RuntimeError, match="does not enforce the audit chain invariant"):
            ensure_audit_chain_index_unique_index(connection)


def test_audit_chain_index_migration_creates_partial_index_when_wrong_equivalent_exists(tmp_path):
    local_engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'equivalent-audit-index.db'}")
    with local_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TABLE audit_events (
                    id VARCHAR(32) PRIMARY KEY,
                    chain_index INTEGER
                )
                """
            )
        )
        connection.execute(
            text(
                """
                CREATE UNIQUE INDEX legacy_wrong_audit_chain_index
                ON audit_events (chain_index)
                """
            )
        )

        ensure_audit_chain_index_unique_index(connection)

        index_sql = connection.execute(
            text(
                """
                SELECT sql
                FROM sqlite_master
                WHERE type = 'index' AND name = :index_name
                """
            ),
            {"index_name": AUDIT_CHAIN_INDEX_UNIQUE_INDEX_NAME},
        ).scalar_one()

    assert "where chain_index is not null" in " ".join(index_sql.lower().split())


def test_audit_integrity_endpoint_detects_direct_database_tamper():
    with TestClient(app) as client:
        auditor_headers = auth_headers(client, "auditor@accesshub.local")
        valid_before = client.get("/audit-events/integrity", headers=auditor_headers)
        assert valid_before.status_code == 200
        assert valid_before.json()["valid"] is True

    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.event_hash.is_not(None))
            .order_by(AuditEvent.chain_index.desc())
        )
        assert event is not None
        event_id = event.id
        original_summary = event.summary
        original_metadata = event.event_metadata or {}
        db.execute(
            text("UPDATE audit_events SET summary = :summary WHERE id = :event_id"),
            {"summary": f"{original_summary} tampered", "event_id": event_id},
        )
        db.commit()

    try:
        with TestClient(app) as client:
            auditor_headers = auth_headers(client, "auditor@accesshub.local")
            invalid_after = client.get("/audit-events/integrity", headers=auditor_headers)
        assert invalid_after.status_code == 200
        assert invalid_after.json()["valid"] is False
        assert invalid_after.json()["broken_event_id"] == event_id

        with SessionLocal() as db:
            db.execute(
                text("UPDATE audit_events SET summary = :summary WHERE id = :event_id"),
                {"summary": original_summary, "event_id": event_id},
            )
            db.execute(
                text("UPDATE audit_events SET event_metadata = :metadata WHERE id = :event_id"),
                {
                    "metadata": json.dumps({"safe": "tampered-metadata"}),
                    "event_id": event_id,
                },
            )
            db.commit()

        with TestClient(app) as client:
            auditor_headers = auth_headers(client, "auditor@accesshub.local")
            metadata_invalid = client.get("/audit-events/integrity", headers=auditor_headers)
        assert metadata_invalid.status_code == 200
        assert metadata_invalid.json()["valid"] is False
        assert metadata_invalid.json()["broken_event_id"] == event_id
    finally:
        with SessionLocal() as db:
            db.execute(
                text("UPDATE audit_events SET summary = :summary WHERE id = :event_id"),
                {"summary": original_summary, "event_id": event_id},
            )
            db.execute(
                text("UPDATE audit_events SET event_metadata = :metadata WHERE id = :event_id"),
                {"metadata": json.dumps(original_metadata), "event_id": event_id},
            )
            db.commit()


def test_protected_action_audit_stores_correlation_idempotency_session_and_provider_context():
    correlation_id = f"corr-{uuid4().hex}"
    request_id = f"req-{uuid4().hex}"
    idempotency_key = f"idem-{uuid4().hex}"
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        services = client.get("/services", headers=admin_headers).json()
        service = next(item for item in services if item["name"] == "Google Workspace")
        response = client.post(
            f"/connectors/{service['id']}/sync",
            headers={
                **admin_headers,
                "X-Correlation-ID": correlation_id,
                "X-Request-ID": request_id,
                "Idempotency-Key": idempotency_key,
            },
        )

    assert response.status_code == 200
    assert response.headers["X-Correlation-ID"] == correlation_id
    assert response.headers["X-Request-ID"] == request_id
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(
                AuditEvent.action == "connector.synced",
                AuditEvent.entity_id == service["id"],
                AuditEvent.correlation_id == correlation_id,
            )
            .order_by(AuditEvent.created_at.desc())
        )
        assert event is not None
        assert event.idempotency_key == idempotency_key
        assert event.actor_session_id
        assert event.actor_auth_method == "password"
        assert event.actor_provider_key == "demo-password"
        assert event.actor_mfa_status == "not_required"
        assert event.request_method == "POST"
        assert event.request_path == f"/connectors/{service['id']}/sync"
        assert event.client_ip


def test_audited_endpoint_bounds_request_context_fields():
    long_correlation_id = f"corr-{uuid4().hex}-" + ("c" * 200)
    long_idempotency_key = f"idem-{uuid4().hex}-" + ("i" * 400)
    with TestClient(app) as client:
        admin_headers = auth_headers(client)
        services = client.get("/services", headers=admin_headers).json()
        service = next(item for item in services if item["name"] == "Slack")
        response = client.post(
            f"/connectors/{service['id']}/sync",
            headers={
                **admin_headers,
                "X-Correlation-ID": long_correlation_id,
                "Idempotency-Key": long_idempotency_key,
            },
        )

    assert response.status_code == 200
    assert response.headers["X-Correlation-ID"] == long_correlation_id[:120]
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(
                AuditEvent.action == "connector.synced",
                AuditEvent.entity_id == service["id"],
                AuditEvent.idempotency_key == long_idempotency_key[:240],
            )
            .order_by(AuditEvent.created_at.desc())
        )
        assert event is not None
        assert event.correlation_id == long_correlation_id[:120]
        assert event.idempotency_key == long_idempotency_key[:240]
        assert event.request_path == f"/connectors/{service['id']}/sync"
        assert len(event.request_path) <= 500


def test_offboarding_emits_per_grant_revoked_audit_event():
    ensure_app_started()
    employee = create_test_employee()
    with SessionLocal() as db:
        admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
        slack = db.scalar(select(Service).where(Service.name == "Slack"))
        assert admin is not None
        assert slack is not None
        level = db.scalar(
            select(AccessLevel).where(AccessLevel.service_id == slack.id, AccessLevel.name == "Member")
        )
        assert level is not None
        grant = AccessGrant(
            employee_id=employee.id,
            service_id=slack.id,
            access_level_id=level.id,
            granted_by_id=admin.id,
            status=GrantStatus.ACTIVE.value,
            reason="Offboarding audit fixture.",
        )
        db.add(grant)
        db.commit()
        grant_id = grant.id
        service_id = slack.id
        access_level_id = level.id

    with TestClient(app) as client:
        hr_headers = auth_headers(client, "hr@accesshub.local")
        response = client.post("/lifecycle/offboarding", headers=hr_headers, json={"employee_id": employee.id})

    assert response.status_code == 200
    with SessionLocal() as db:
        event = db.scalar(
            select(AuditEvent)
            .where(AuditEvent.action == "access_grant.revoked", AuditEvent.entity_id == grant_id)
            .order_by(AuditEvent.created_at.desc())
        )
        assert event is not None
        assert event.event_metadata["previous_status"] == GrantStatus.ACTIVE.value
        assert event.event_metadata["service_id"] == service_id
        assert event.event_metadata["access_level_id"] == access_level_id
        assert event.event_metadata["source"] == "offboarding"
        assert "offboarding" in event.event_metadata["reason"]

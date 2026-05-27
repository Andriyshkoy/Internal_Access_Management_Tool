from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.approval_policies import backfill_access_request_policies, ensure_seed_approval_policies
from app.audit import audit
from app.config import get_settings
from app.models import (
    AccessGrant,
    AccessLevel,
    AccessRequest,
    AuthProvider,
    Department,
    Employee,
    LifecycleTemplate,
    MockConnectorRun,
    ProvisioningJob,
    ProvisioningType,
    RequestStatus,
    SecretAccessGrant,
    SecretKind,
    SecretRecord,
    SecretVersion,
    Service,
    ServiceCriticality,
    UserRole,
)
from app.security import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    masked_hint,
)

DEMO_SECRETS = {
    "Release automation token": {
        "service_name": "GitHub",
        "owner_email": "owner@accesshub.local",
        "kind": SecretKind.TOKEN.value,
        "value": "ghp_demo_release_token_9xL2",
        "due_offset_days": 21,
    },
    "Restricted billing API key": {
        "service_name": "Stripe",
        "owner_email": "admin@accesshub.local",
        "kind": SecretKind.API_KEY.value,
        "value": "sk_live_demo_restricted_8pQ4",
        "due_offset_days": -2,
    },
}


def ensure_demo_secret_version(
    db: Session,
    record: SecretRecord,
    value: str,
    owner: Employee,
    rotation_due_at: datetime,
) -> None:
    record.current_version = record.current_version or 1
    record.last_rotated_at = record.last_rotated_at or record.created_at
    record.rotation_required_reason = record.rotation_required_reason or ""
    record.force_rotation_after_reveal = bool(record.force_rotation_after_reveal)
    version = db.scalar(
        select(SecretVersion).where(
            SecretVersion.secret_id == record.id,
            SecretVersion.version_number == 1,
        )
    )
    encrypted_value = record.encrypted_value
    hint = record.masked_hint
    if version is None:
        db.add(
            SecretVersion(
                secret_id=record.id,
                version_number=1,
                encrypted_value=encrypted_value,
                masked_hint=hint,
                key_version=record.key_version or "v1",
                created_at=record.created_at,
                created_by_id=owner.id,
                rotation_due_at=rotation_due_at,
                rotation_reason="Initial demo version",
            )
        )
    elif record.current_version == 1:
        version.encrypted_value = encrypted_value
        version.masked_hint = hint
        version.key_version = record.key_version or "v1"
        version.rotation_due_at = rotation_due_at


def ensure_owner_secret_grant(db: Session, record: SecretRecord, owner: Employee) -> None:
    admin = db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local"))
    existing_grant = db.scalar(
        select(SecretAccessGrant).where(
            SecretAccessGrant.secret_id == record.id,
            SecretAccessGrant.employee_id == owner.id,
        )
    )
    if existing_grant is None and admin is not None:
        db.add(
            SecretAccessGrant(
                secret_id=record.id,
                employee_id=owner.id,
                granted_by_id=admin.id,
            )
        )
    elif existing_grant is not None:
        existing_grant.can_reveal = True

    if admin is None or admin.id == owner.id:
        return
    admin_grant = db.scalar(
        select(SecretAccessGrant).where(
            SecretAccessGrant.secret_id == record.id,
            SecretAccessGrant.employee_id == admin.id,
        )
    )
    if admin_grant is None:
        db.add(
            SecretAccessGrant(
                secret_id=record.id,
                employee_id=admin.id,
                granted_by_id=admin.id,
            )
        )
    else:
        admin_grant.can_reveal = True


def repair_demo_secrets(db: Session) -> None:
    for name, definition in DEMO_SECRETS.items():
        service = db.scalar(select(Service).where(Service.name == definition["service_name"]))
        owner = db.scalar(select(Employee).where(Employee.email == definition["owner_email"]))
        if service is None or owner is None:
            continue

        record = db.scalar(select(SecretRecord).where(SecretRecord.name == name))
        rotation_due_at = datetime.now(timezone.utc) + timedelta(days=definition["due_offset_days"])
        if record is None:
            record = SecretRecord(
                service_id=service.id,
                owner_id=owner.id,
                name=name,
                kind=definition["kind"],
                encrypted_value=encrypt_secret(definition["value"]),
                masked_hint=masked_hint(definition["value"]),
                key_version="v1",
                current_version=1,
                rotation_due_at=rotation_due_at,
                last_rotated_at=datetime.now(timezone.utc),
                rotation_interval_days=max(definition["due_offset_days"], 1),
            )
            db.add(record)
            db.flush()
        else:
            try:
                decrypt_secret(record.encrypted_value)
            except SecretDecryptionError:
                record.encrypted_value = encrypt_secret(definition["value"])
                record.masked_hint = masked_hint(definition["value"])
                record.key_version = "v1"
            record.service_id = service.id
            record.owner_id = owner.id
            record.kind = definition["kind"]
            record.rotation_due_at = record.rotation_due_at or rotation_due_at
            record.current_version = record.current_version or 1
            record.last_rotated_at = record.last_rotated_at or record.created_at
            record.rotation_required_reason = record.rotation_required_reason or ""
            record.force_rotation_after_reveal = bool(record.force_rotation_after_reveal)
            record.rotation_interval_days = record.rotation_interval_days or max(
                definition["due_offset_days"],
                1,
            )

        ensure_demo_secret_version(db, record, definition["value"], owner, rotation_due_at)
        ensure_owner_secret_grant(db, record, owner)


DEMO_PROVISIONING_TYPES = {
    "Google Workspace": ProvisioningType.API_MOCK.value,
    "Slack": ProvisioningType.INVITE.value,
    "GitHub": ProvisioningType.HYBRID.value,
    "Figma": ProvisioningType.MANUAL.value,
    "Stripe": ProvisioningType.VAULT.value,
}


def ensure_seed_auth_providers(db: Session) -> None:
    settings = get_settings()
    allowed_domains = settings.auth_mock_oidc_allowed_domains or ["accesshub.local"]
    provider_definitions = [
        {
            "key": "demo-password",
            "provider_type": "demo_password",
            "display_name": "Demo password",
            "enabled": settings.auth_demo_password_enabled,
            "issuer_url": None,
            "client_id": None,
            "scopes": [],
            "email_claim": "email",
            "subject_claim": "sub",
            "groups_claim": "groups",
            "role_mapping": {},
            "enforce_role_mapping": False,
            "allowed_domains": [],
            "mfa_required": settings.auth_mfa_required,
            "mfa_claim": None,
            "mfa_satisfied_values": [],
        },
        {
            "key": "mock-corporate",
            "provider_type": "oidc_mock",
            "display_name": "Mock corporate SSO",
            "enabled": settings.auth_mock_oidc_enabled,
            "issuer_url": "mock://accesshub",
            "client_id": "accesshub-mock",
            "scopes": ["openid", "email", "profile", "groups"],
            "email_claim": "email",
            "subject_claim": "sub",
            "groups_claim": "groups",
            "role_mapping": {},
            "enforce_role_mapping": False,
            "allowed_domains": allowed_domains,
            "mfa_required": settings.auth_mfa_required,
            "mfa_claim": "amr",
            "mfa_satisfied_values": ["mfa", "otp", "webauthn", "phishing_resistant"],
        },
    ]
    for definition in provider_definitions:
        provider = db.scalar(select(AuthProvider).where(AuthProvider.key == definition["key"]))
        if provider is None:
            db.add(AuthProvider(**definition))
            continue
        for field, value in definition.items():
            setattr(provider, field, value)


def repair_demo_provisioning(db: Session) -> None:
    for service_name, provisioning_type in DEMO_PROVISIONING_TYPES.items():
        service = db.scalar(select(Service).where(Service.name == service_name))
        if service is None:
            continue
        service.provisioning_type = provisioning_type
        if provisioning_type != ProvisioningType.VAULT.value:
            service.provisioning_config = service.provisioning_config or {}

    stripe = db.scalar(select(Service).where(Service.name == "Stripe"))
    stripe_secret = db.scalar(select(SecretRecord).where(SecretRecord.name == "Restricted billing API key"))
    if stripe is not None and stripe_secret is not None:
        stripe.provisioning_config = {"secret_ids": [stripe_secret.id]}

    approved_requests = list(
        db.scalars(
            select(AccessRequest)
            .where(AccessRequest.status == RequestStatus.APPROVED.value)
            .options(selectinload(AccessRequest.service))
        )
    )
    for access_request in approved_requests:
        existing_job = db.scalar(
            select(ProvisioningJob).where(ProvisioningJob.request_id == access_request.id)
        )
        if existing_job is None:
            db.add(
                ProvisioningJob(
                    request_id=access_request.id,
                    provisioning_type=access_request.service.provisioning_type,
                    provisioning_config=access_request.service.provisioning_config or {},
                    created_by_id=access_request.decided_by_id,
                )
            )


def repair_demo_access_levels(db: Session) -> None:
    figma = db.scalar(select(Service).where(Service.name == "Figma"))
    if figma is not None:
        add_level(db, figma, "Viewer", "View design files and prototypes.", 2)


def get_or_create_department(db: Session, name: str, description: str) -> Department:
    department = db.scalar(select(Department).where(Department.name == name))
    if department:
        return department
    department = Department(name=name, description=description)
    db.add(department)
    db.flush()
    return department


def get_or_create_employee(
    db: Session,
    email: str,
    full_name: str,
    title: str,
    role: UserRole,
    department: Department,
    manager: Employee | None = None,
) -> Employee:
    employee = db.scalar(select(Employee).where(Employee.email == email))
    if employee:
        return employee
    employee = Employee(
        email=email,
        full_name=full_name,
        title=title,
        role=role.value,
        department_id=department.id,
        manager_id=manager.id if manager else None,
        password_hash=hash_password("demo123"),
    )
    db.add(employee)
    db.flush()
    return employee


def get_or_create_service(
    db: Session,
    name: str,
    category: str,
    description: str,
    criticality: ServiceCriticality,
    owner: Employee,
    connector_type: str,
    provisioning_type: str,
    contains_secrets: bool,
) -> Service:
    service = db.scalar(select(Service).where(Service.name == name))
    if service:
        service.provisioning_type = provisioning_type
        service.connector_type = connector_type
        service.contains_secrets = contains_secrets
        return service
    service = Service(
        name=name,
        category=category,
        description=description,
        criticality=criticality.value,
        owner_id=owner.id,
        connector_type=connector_type,
        provisioning_type=provisioning_type,
        contains_secrets=contains_secrets,
    )
    db.add(service)
    db.flush()
    return service


def add_level(db: Session, service: Service, name: str, description: str, risk_score: int) -> AccessLevel:
    level = db.scalar(
        select(AccessLevel).where(AccessLevel.service_id == service.id, AccessLevel.name == name)
    )
    if level:
        return level
    level = AccessLevel(
        service_id=service.id,
        name=name,
        description=description,
        risk_score=risk_score,
    )
    db.add(level)
    db.flush()
    return level


def seed_database(db: Session) -> None:
    if db.scalar(select(Employee).where(Employee.email == "admin@accesshub.local")):
        ensure_seed_auth_providers(db)
        ensure_seed_approval_policies(db)
        repair_demo_access_levels(db)
        repair_demo_secrets(db)
        repair_demo_provisioning(db)
        backfill_access_request_policies(db)
        db.commit()
        return

    people = get_or_create_department(db, "People", "HR, onboarding and employee lifecycle")
    engineering = get_or_create_department(db, "Engineering", "Product engineering and platform")
    marketing = get_or_create_department(db, "Marketing", "Growth, brand and analytics")
    security = get_or_create_department(db, "Security", "Access governance and risk control")

    admin = get_or_create_employee(
        db, "admin@accesshub.local", "Алексей Орлов", "Security Lead", UserRole.SECURITY_ADMIN, security
    )
    hr = get_or_create_employee(db, "hr@accesshub.local", "Мария Соколова", "HR Partner", UserRole.HR, people)
    manager = get_or_create_employee(
        db, "manager@accesshub.local", "Ирина Волкова", "Engineering Manager", UserRole.MANAGER, engineering
    )
    owner = get_or_create_employee(
        db, "owner@accesshub.local", "Дмитрий Ким", "Platform Owner", UserRole.SERVICE_OWNER, engineering, manager
    )
    employee = get_or_create_employee(
        db, "employee@accesshub.local", "Антон Лебедев", "Backend Engineer", UserRole.EMPLOYEE, engineering, manager
    )
    get_or_create_employee(
        db, "auditor@accesshub.local", "Елена Морозова", "Internal Auditor", UserRole.AUDITOR, security
    )
    marketer = get_or_create_employee(
        db, "marketer@accesshub.local", "Ольга Павлова", "Performance Marketer", UserRole.EMPLOYEE, marketing
    )

    google = get_or_create_service(
        db,
        "Google Workspace",
        "Identity",
        "Corporate mail, calendar and groups.",
        ServiceCriticality.CRITICAL,
        admin,
        "mock_google",
        ProvisioningType.API_MOCK.value,
        False,
    )
    slack = get_or_create_service(
        db,
        "Slack",
        "Communication",
        "Company workspace and private channels.",
        ServiceCriticality.HIGH,
        manager,
        "mock_slack",
        ProvisioningType.INVITE.value,
        False,
    )
    github = get_or_create_service(
        db,
        "GitHub",
        "Engineering",
        "Source code repositories and deployment workflows.",
        ServiceCriticality.CRITICAL,
        owner,
        "mock_github",
        ProvisioningType.HYBRID.value,
        True,
    )
    figma = get_or_create_service(
        db,
        "Figma",
        "Design",
        "Design files and prototypes.",
        ServiceCriticality.MEDIUM,
        manager,
        "manual",
        ProvisioningType.MANUAL.value,
        False,
    )
    stripe = get_or_create_service(
        db,
        "Stripe",
        "Finance",
        "Payments, invoices and billing exports.",
        ServiceCriticality.CRITICAL,
        admin,
        "manual",
        ProvisioningType.VAULT.value,
        True,
    )

    google_user = add_level(db, google, "User", "Mailbox and calendar access.", 4)
    add_level(db, google, "Admin", "Workspace admin console access.", 10)
    slack_member = add_level(db, slack, "Member", "Workspace member access.", 3)
    slack_admin = add_level(db, slack, "Admin", "Workspace admin access.", 8)
    add_level(db, github, "Read", "Read-only repository access.", 4)
    github_write = add_level(db, github, "Write", "Push access to engineering repositories.", 8)
    github_admin = add_level(db, github, "Admin", "Repository and organization administration.", 10)
    add_level(db, figma, "Viewer", "View design files and prototypes.", 2)
    figma_editor = add_level(db, figma, "Editor", "Edit design files.", 5)
    stripe_read = add_level(db, stripe, "Read-only", "Read finance reports.", 8)

    for target, level, reason in [
        (employee, google_user, "Base engineering onboarding"),
        (employee, slack_member, "Team communication"),
        (employee, github_write, "Backend delivery"),
        (owner, github_admin, "Service ownership"),
        (marketer, google_user, "Marketing onboarding"),
        (marketer, figma_editor, "Landing page collaboration"),
    ]:
        db.add(
            AccessGrant(
                employee_id=target.id,
                service_id=level.service_id,
                access_level_id=level.id,
                granted_by_id=admin.id,
                reason=reason,
            )
        )

    db.add(
        AccessRequest(
            requester_id=manager.id,
            employee_id=employee.id,
            service_id=stripe.id,
            access_level_id=stripe_read.id,
            justification="Need billing export for engineering cost reconciliation.",
            status=RequestStatus.PENDING.value,
        )
    )
    db.add(
        AccessRequest(
            requester_id=employee.id,
            employee_id=employee.id,
            service_id=github.id,
            access_level_id=github_admin.id,
            justification="Temporary repository administration for release migration.",
            status=RequestStatus.PENDING.value,
        )
    )
    campaign_request = AccessRequest(
        requester_id=hr.id,
        employee_id=marketer.id,
        service_id=slack.id,
        access_level_id=slack_admin.id,
        justification="Manage agency channels during campaign launch.",
        status=RequestStatus.APPROVED.value,
        decided_by_id=manager.id,
        decided_at=datetime.now(timezone.utc),
        decision_note="Approved for campaign launch window.",
    )
    db.add(campaign_request)
    db.flush()
    db.add(
        ProvisioningJob(
            request_id=campaign_request.id,
            provisioning_type=slack.provisioning_type,
            provisioning_config=slack.provisioning_config or {},
            created_by_id=manager.id,
        )
    )

    db.add(
        LifecycleTemplate(
            name="Engineering Backend Developer",
            department_name="Engineering",
            title_pattern="Backend Engineer",
            access_level_ids=[google_user.id, slack_member.id, github_write.id],
            checklist=[
                {"label": "Create corporate identity", "owner_role": "hr", "status": "open"},
                {"label": "Grant engineering baseline accesses", "owner_role": "service_owner", "status": "open"},
                {"label": "Confirm manager review after first week", "owner_role": "manager", "status": "open"},
            ],
        )
    )

    repair_demo_secrets(db)
    repair_demo_provisioning(db)
    ensure_seed_approval_policies(db)
    backfill_access_request_policies(db)

    for service in [google, slack, github, figma, stripe]:
        db.add(
            MockConnectorRun(
                service_id=service.id,
                status="attention" if service.name == "Stripe" else "healthy",
                message="Manual verification required" if service.name == "Stripe" else "Last sync completed",
                pending_actions=[
                    {"type": "review_orphaned_access", "count": 1}
                ]
                if service.name == "Stripe"
                else [],
            )
        )

    audit(db, admin, "seed.created", "system", "demo", "Demo workspace seeded")
    ensure_seed_auth_providers(db)
    db.commit()

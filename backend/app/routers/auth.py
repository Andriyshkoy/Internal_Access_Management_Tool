from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import audit, bind_audit_auth_context
from app.config import get_settings
from app.db import get_db
from app.models import (
    AuthIdentity,
    AuthProvider,
    AuthSession,
    Employee,
    EmployeeStatus,
    UserRole,
    utcnow,
)
from app.schemas import (
    AuthConfigOut,
    AuthLogoutOut,
    AuthMfaReadinessOut,
    AuthProviderOut,
    AuthProviderPublic,
    AuthSessionOut,
    EmployeeOut,
    LoginRequest,
    MockOidcCallbackRequest,
    TokenResponse,
)
from app.security import (
    create_access_token,
    get_current_auth_session,
    get_current_user,
    require_roles,
    token_expires_at,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

DEMO_PASSWORD_PROVIDER_KEY = "demo-password"
MOCK_OIDC_PROVIDER_KEY = "mock-corporate"
SENSITIVE_CLAIM_KEYWORDS = (
    "api-key",
    "api_key",
    "apikey",
    "token",
    "password",
    "secret",
    "code",
    "assertion",
    "credential",
)


def password_login_enabled() -> bool:
    settings = get_settings()
    return settings.auth_mode == "demo_password" and settings.auth_demo_password_enabled


def mock_oidc_enabled() -> bool:
    settings = get_settings()
    return settings.auth_mode == "oidc_mock" and settings.auth_mock_oidc_enabled


def provider_public(provider: AuthProvider) -> AuthProviderPublic:
    return AuthProviderPublic(
        key=provider.key,
        provider_type=provider.provider_type,
        display_name=provider.display_name,
        enabled=provider.enabled,
        mfa_required=provider.mfa_required or get_settings().auth_mfa_required,
    )


def available_public_providers(db: Session) -> list[AuthProviderPublic]:
    settings = get_settings()
    providers = list(
        db.scalars(
            select(AuthProvider)
            .where(AuthProvider.enabled.is_(True))
            .order_by(AuthProvider.display_name)
        )
    )
    public_providers: list[AuthProviderPublic] = []
    for provider in providers:
        if provider.provider_type == "oidc_mock" and settings.auth_mode == "oidc_mock" and settings.auth_mock_oidc_enabled:
            public_providers.append(provider_public(provider))
        elif provider.provider_type == "oidc" and settings.auth_mode == "oidc":
            public_providers.append(provider_public(provider))
    return public_providers


def auth_session_out(auth_session: AuthSession) -> AuthSessionOut:
    return AuthSessionOut(
        session_id=auth_session.id,
        employee_id=auth_session.employee_id,
        auth_method=auth_session.auth_method,
        provider_key=auth_session.provider_key,
        mfa_required=auth_session.mfa_required,
        mfa_status=auth_session.mfa_status,
        external_subject=auth_session.external_subject,
        created_at=auth_session.created_at,
        expires_at=auth_session.expires_at,
        revoked_at=auth_session.revoked_at,
    )


def audit_auth_failure(
    db: Session,
    *,
    action: str = "auth.login_failure",
    entity_id: str,
    summary: str,
    metadata: dict[str, Any],
) -> None:
    audit(db, None, action, "auth", entity_id, summary, metadata)
    db.commit()


def issue_session_token(
    db: Session,
    user: Employee,
    *,
    provider: AuthProvider | None,
    provider_key: str | None,
    auth_method: str,
    mfa_required: bool,
    mfa_status: str,
    external_subject: str | None = None,
) -> TokenResponse:
    expires_at = token_expires_at()
    auth_session = AuthSession(
        employee_id=user.id,
        provider_id=provider.id if provider else None,
        auth_method=auth_method,
        provider_key=provider_key,
        mfa_required=mfa_required,
        mfa_status=mfa_status,
        external_subject=external_subject,
        expires_at=expires_at,
    )
    db.add(auth_session)
    db.flush()
    bind_audit_auth_context(db, auth_session)
    token = create_access_token(
        user.id,
        {
            "sid": auth_session.id,
            "role": user.role,
            "auth_method": auth_method,
            "provider_key": provider_key,
            "mfa_status": mfa_status,
        },
        expires_at=expires_at,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        session_id=auth_session.id,
        auth_method=auth_method,
        provider_key=provider_key,
        mfa_required=mfa_required,
        mfa_status=mfa_status,
    )


def get_provider(db: Session, provider_key: str) -> AuthProvider | None:
    return db.scalar(select(AuthProvider).where(AuthProvider.key == provider_key))


def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower() if "@" in email else ""


def normalized_domains(provider: AuthProvider) -> list[str]:
    provider_domains = provider.allowed_domains if isinstance(provider.allowed_domains, list) else []
    settings_domains = get_settings().auth_mock_oidc_allowed_domains
    domains = provider_domains or settings_domains
    return [str(domain).strip().lower().removeprefix("@") for domain in domains if str(domain).strip()]


def claim_value(claims: dict[str, Any], claim_name: str | None) -> Any:
    if not claim_name:
        return None
    return claims.get(claim_name)


def values_from_claim(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, list | tuple | set):
        return {str(item).strip().lower() for item in value if str(item).strip()}
    return {str(value).strip().lower()} if str(value).strip() else set()


def mfa_is_satisfied(provider: AuthProvider, payload: MockOidcCallbackRequest) -> bool:
    claim_values = values_from_claim(claim_value(payload.claims, provider.mfa_claim))
    satisfied_values = values_from_claim(provider.mfa_satisfied_values or ["mfa"])
    return bool(claim_values & satisfied_values)


def sensitive_claim_key(key: str) -> bool:
    lowered = key.lower()
    return any(keyword in lowered for keyword in SENSITIVE_CLAIM_KEYWORDS)


def safe_claim_names(provider: AuthProvider) -> set[str]:
    names = {
        "sub",
        "email",
        "groups",
        "role",
        "roles",
    }
    for claim_name in (
        provider.subject_claim,
        provider.email_claim,
        provider.groups_claim,
        provider.mfa_claim,
    ):
        if claim_name:
            names.add(str(claim_name))
    return {name for name in names if name and not sensitive_claim_key(name)}


def sanitize_claim_value(value: Any) -> Any:
    if isinstance(value, str):
        return value[:240]
    if isinstance(value, int | float | bool) or value is None:
        return value
    if isinstance(value, list | tuple | set):
        sanitized_items = []
        for item in list(value)[:25]:
            if isinstance(item, str):
                sanitized_items.append(item[:240])
            elif isinstance(item, int | float | bool) or item is None:
                sanitized_items.append(item)
        return sanitized_items
    return None


def sanitize_claims(claims: dict[str, Any], provider: AuthProvider) -> dict[str, Any]:
    safe_names = safe_claim_names(provider)
    sanitized: dict[str, Any] = {}
    for raw_key, raw_value in claims.items():
        key = str(raw_key)[:100]
        if key not in safe_names or sensitive_claim_key(key):
            continue
        sanitized_value = sanitize_claim_value(raw_value)
        if sanitized_value is not None:
            sanitized[key] = sanitized_value
    return sanitized


def infer_claimed_roles(provider: AuthProvider, claims: dict[str, Any]) -> set[str]:
    roles = values_from_claim(claims.get("role")) | values_from_claim(claims.get("roles"))
    group_values = values_from_claim(claim_value(claims, provider.groups_claim))
    role_mapping = provider.role_mapping if isinstance(provider.role_mapping, dict) else {}
    for group in group_values:
        mapped_role = role_mapping.get(group) or role_mapping.get(group.lower())
        if mapped_role:
            roles.add(str(mapped_role).strip().lower())
    return {role for role in roles if role}


@router.get("/config", response_model=AuthConfigOut)
def auth_config(db: Session = Depends(get_db)) -> AuthConfigOut:
    settings = get_settings()
    return AuthConfigOut(
        auth_mode=settings.auth_mode,
        password_login_enabled=password_login_enabled(),
        demo_accounts_enabled=password_login_enabled() and settings.seed_demo_data,
        providers=available_public_providers(db),
        mfa=AuthMfaReadinessOut(required=settings.auth_mfa_required),
    )


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    if not password_login_enabled():
        audit(db, None, "auth.password_disabled_attempt", "auth", payload.email, "Password login is disabled")
        audit(db, None, "auth.login_failure", "auth", payload.email, "Password login failed", {"reason": "password_disabled"})
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Password login is disabled")

    user = db.scalar(select(Employee).where(Employee.email == payload.email))
    if user is None or not verify_password(payload.password, user.password_hash):
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Password login failed",
            metadata={"auth_method": "password", "reason": "invalid_credentials"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if user.status != EmployeeStatus.ACTIVE.value:
        audit_auth_failure(
            db,
            entity_id=user.id,
            summary="Inactive user attempted password login",
            metadata={"auth_method": "password", "reason": "inactive_user"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not active")

    mfa_required = get_settings().auth_mfa_required
    if mfa_required:
        audit_auth_failure(
            db,
            action="auth.mfa_not_satisfied",
            entity_id=user.id,
            summary="Password login could not satisfy MFA requirement",
            metadata={"auth_method": "password", "mfa_required": True},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MFA is required")

    provider = get_provider(db, DEMO_PASSWORD_PROVIDER_KEY)
    response = issue_session_token(
        db,
        user,
        provider=provider,
        provider_key=DEMO_PASSWORD_PROVIDER_KEY,
        auth_method="password",
        mfa_required=False,
        mfa_status="not_required",
    )
    audit(
        db,
        user,
        "auth.login_success",
        "employee",
        user.id,
        f"{user.email} signed in with demo password",
        {"auth_method": "password", "session_id": response.session_id},
    )
    db.commit()
    return response


@router.post("/oidc/mock/callback", response_model=TokenResponse)
def mock_oidc_callback(
    payload: MockOidcCallbackRequest,
    db: Session = Depends(get_db),
) -> TokenResponse:
    if not mock_oidc_enabled():
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Mock OIDC login is disabled",
            metadata={"auth_method": "oidc_mock", "reason": "mock_oidc_disabled"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Mock OIDC login is disabled")

    provider = get_provider(db, payload.provider_key)
    if provider is None or provider.provider_type != "oidc_mock" or not provider.enabled:
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Mock OIDC provider is unavailable",
            metadata={"auth_method": "oidc_mock", "provider_key": payload.provider_key, "reason": "provider_unavailable"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Mock OIDC provider is unavailable")

    allowed_domains = normalized_domains(provider)
    domain = email_domain(payload.email)
    if allowed_domains and domain not in allowed_domains:
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Mock OIDC login rejected for untrusted email domain",
            metadata={"auth_method": "oidc_mock", "provider_key": provider.key, "reason": "untrusted_domain", "domain": domain},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Email domain is not trusted")

    external_subject = (
        payload.external_subject
        or claim_value(payload.claims, provider.subject_claim)
        or payload.email
    )
    external_subject = str(external_subject).strip()
    if not external_subject:
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Mock OIDC login failed without subject",
            metadata={"auth_method": "oidc_mock", "provider_key": provider.key, "reason": "missing_subject"},
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="External subject is required")

    identity = db.scalar(
        select(AuthIdentity).where(
            AuthIdentity.provider_id == provider.id,
            AuthIdentity.external_subject == external_subject,
        )
    )
    user = identity.employee if identity else db.scalar(select(Employee).where(Employee.email == payload.email))
    if user is None:
        audit_auth_failure(
            db,
            entity_id=payload.email,
            summary="Mock OIDC login failed because no employee matched the identity",
            metadata={"auth_method": "oidc_mock", "provider_key": provider.key, "reason": "employee_not_found"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Employee is not allowed to sign in")
    if user.status != EmployeeStatus.ACTIVE.value:
        audit_auth_failure(
            db,
            entity_id=user.id,
            summary="Inactive user attempted mock OIDC login",
            metadata={"auth_method": "oidc_mock", "provider_key": provider.key, "reason": "inactive_user"},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not active")

    mfa_required = get_settings().auth_mfa_required or provider.mfa_required
    mfa_status = "not_required"
    if mfa_required:
        if not mfa_is_satisfied(provider, payload):
            audit_auth_failure(
                db,
                action="auth.mfa_not_satisfied",
                entity_id=user.id,
                summary="Mock OIDC login did not satisfy MFA requirement",
                metadata={"auth_method": "oidc_mock", "provider_key": provider.key, "mfa_required": True},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MFA is required")
        mfa_status = "satisfied"
        audit(
            db,
            user,
            "auth.mfa_required",
            "employee",
            user.id,
            "MFA requirement was satisfied by provider claim",
            {"auth_method": "oidc_mock", "provider_key": provider.key, "mfa_status": mfa_status},
        )

    claimed_roles = infer_claimed_roles(provider, payload.claims)
    if claimed_roles and user.role not in claimed_roles:
        audit(
            db,
            user,
            "auth.role_claim_mismatch",
            "employee",
            user.id,
            "Provider role claims did not match employee role",
            {
                "auth_method": "oidc_mock",
                "provider_key": provider.key,
                "employee_role": user.role,
                "claimed_roles": sorted(claimed_roles),
                "enforced": provider.enforce_role_mapping,
            },
        )
        if provider.enforce_role_mapping:
            db.commit()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Provider role claims are not allowed")

    claims_snapshot = sanitize_claims(payload.claims, provider)
    identity_action = "auth.identity_updated"
    if identity is None:
        identity = AuthIdentity(
            employee_id=user.id,
            provider_id=provider.id,
            external_subject=external_subject,
            external_email=payload.email,
            claims_snapshot=claims_snapshot,
            last_login_at=utcnow(),
        )
        db.add(identity)
        identity_action = "auth.identity_linked"
    else:
        identity.employee_id = user.id
        identity.external_email = payload.email
        identity.claims_snapshot = claims_snapshot
        identity.last_login_at = utcnow()
    db.flush()
    audit(
        db,
        user,
        identity_action,
        "auth_identity",
        identity.id,
        "External identity mapping was updated",
        {"provider_key": provider.key, "external_subject": external_subject},
    )

    response = issue_session_token(
        db,
        user,
        provider=provider,
        provider_key=provider.key,
        auth_method="oidc_mock",
        mfa_required=mfa_required,
        mfa_status=mfa_status,
        external_subject=external_subject,
    )
    audit(
        db,
        user,
        "auth.mock_sso_login",
        "employee",
        user.id,
        f"{user.email} signed in with mock corporate SSO",
        {
            "auth_method": "oidc_mock",
            "provider_key": provider.key,
            "session_id": response.session_id,
            "claims_keys": sorted(claims_snapshot.keys()) if isinstance(claims_snapshot, dict) else [],
        },
    )
    audit(
        db,
        user,
        "auth.login_success",
        "employee",
        user.id,
        f"{user.email} signed in",
        {"auth_method": "oidc_mock", "provider_key": provider.key, "session_id": response.session_id},
    )
    db.commit()
    return response


@router.get("/session", response_model=AuthSessionOut)
def current_session(
    auth_session: AuthSession = Depends(get_current_auth_session),
    current_user: Employee = Depends(get_current_user),
) -> AuthSessionOut:
    if auth_session.employee_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session subject mismatch")
    return auth_session_out(auth_session)


@router.post("/logout", response_model=AuthLogoutOut)
def logout(
    auth_session: AuthSession = Depends(get_current_auth_session),
    current_user: Employee = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuthLogoutOut:
    db_session = db.get(AuthSession, auth_session.id)
    if db_session is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session not found")
    db_session.revoked_at = utcnow()
    audit(
        db,
        current_user,
        "auth.logout",
        "auth_session",
        db_session.id,
        f"{current_user.email} signed out",
        {"auth_method": db_session.auth_method, "provider_key": db_session.provider_key},
    )
    db.commit()
    return AuthLogoutOut(revoked=True)


@router.get("/providers", response_model=list[AuthProviderOut])
def providers(
    _: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.AUDITOR)),
    db: Session = Depends(get_db),
) -> list[AuthProvider]:
    return list(db.scalars(select(AuthProvider).order_by(AuthProvider.display_name)))


@router.get("/me", response_model=EmployeeOut)
def me(current_user: Employee = Depends(get_current_user)) -> Employee:
    return current_user

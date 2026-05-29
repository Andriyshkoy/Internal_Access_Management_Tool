from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import and_, false, func, or_, select
from sqlalchemy.orm import Session, aliased, joinedload

from app.audit import audit
from app.db import get_db
from app.models import (
    AccessGrant,
    Employee,
    GrantStatus,
    SecretAccessGrant,
    SecretRecord,
    SecretVersion,
    Service,
    UserRole,
)
from app.policies import ensure_can_manage_service, get_service_or_404
from app.schemas import (
    SecretCreate,
    SecretOut,
    SecretRevealOut,
    SecretRevealRequest,
    SecretRotate,
    SecretVersionOut,
)
from app.security import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    get_current_user,
    is_admin,
    masked_hint,
)

router = APIRouter(prefix="/vault", tags=["vault"])
DUE_SOON_DAYS = 7


def secret_options():
    return (
        joinedload(SecretRecord.service).joinedload(Service.owner).joinedload(Employee.department),
        joinedload(SecretRecord.service).joinedload(Service.access_levels),
        joinedload(SecretRecord.owner).joinedload(Employee.department),
    )


def secret_version_options():
    return (joinedload(SecretVersion.created_by).joinedload(Employee.department),)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def rotation_due_from_interval(
    rotation_due_at: datetime | None,
    rotation_interval_days: int | None,
    now: datetime,
) -> datetime | None:
    if rotation_due_at is not None:
        return rotation_due_at
    if rotation_interval_days:
        return now + timedelta(days=rotation_interval_days)
    return None


def rotation_status(record: SecretRecord, now: datetime | None = None) -> str:
    current_time = now or datetime.now(timezone.utc)
    if as_utc(record.rotation_required_at) is not None:
        return "required"
    due_at = as_utc(record.rotation_due_at)
    if due_at is None:
        return "ok"
    if due_at <= current_time:
        return "overdue"
    if due_at <= current_time + timedelta(days=DUE_SOON_DAYS):
        return "due_soon"
    return "ok"


def rotation_required(record: SecretRecord, now: datetime | None = None) -> bool:
    return rotation_status(record, now) in {"required", "overdue"}


@router.get("/secrets", response_model=list[SecretOut])
def list_secrets(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[SecretRecord]:
    statement = (
        scope_secret_records(select(SecretRecord), current_user)
        .options(*secret_options())
        .order_by(SecretRecord.created_at.desc())
    )
    result = db.execute(statement)
    return [decorate_secret(db, current_user, record) for record in result.unique().scalars()]


def scope_secret_records(statement, user: Employee):
    if is_admin(user):
        return statement
    granted_secret_ids = active_metadata_grant_secret_ids(user)
    return statement.where(
        or_(
            SecretRecord.owner_id == user.id,
            SecretRecord.service.has(Service.owner_id == user.id),
            SecretRecord.id.in_(granted_secret_ids),
        )
    )


def active_metadata_grant_secret_ids(
    user: Employee,
    now: datetime | None = None,
):
    current_time = now or datetime.now(timezone.utc)
    linked_secret = aliased(SecretRecord)
    statement = (
        select(SecretAccessGrant.secret_id)
        .join(linked_secret, SecretAccessGrant.secret_id == linked_secret.id)
        .outerjoin(AccessGrant, SecretAccessGrant.access_grant_id == AccessGrant.id)
        .where(
            SecretAccessGrant.employee_id == user.id,
            SecretAccessGrant.can_reveal.is_(True),
            or_(SecretAccessGrant.expires_at.is_(None), SecretAccessGrant.expires_at > current_time),
            or_(
                SecretAccessGrant.max_reveals.is_(None),
                func.coalesce(SecretAccessGrant.reveals_used, 0) < SecretAccessGrant.max_reveals,
            ),
            or_(
                SecretAccessGrant.access_grant_id.is_(None),
                and_(
                    AccessGrant.id.is_not(None),
                    AccessGrant.status == GrantStatus.ACTIVE.value,
                    AccessGrant.employee_id == SecretAccessGrant.employee_id,
                    AccessGrant.service_id == linked_secret.service_id,
                    or_(AccessGrant.expires_at.is_(None), AccessGrant.expires_at > current_time),
                ),
            ),
        )
    )
    if user.role == UserRole.AUDITOR.value:
        return statement.where(false())
    return statement


@router.post("/secrets", response_model=SecretOut)
def create_secret(
    payload: SecretCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> SecretRecord:
    service = get_service_or_404(db, payload.service_id)
    ensure_can_manage_service(current_user, service)
    now = datetime.now(timezone.utc)
    due_at = rotation_due_from_interval(payload.rotation_due_at, payload.rotation_interval_days, now)
    encrypted_value = encrypt_secret(payload.value)
    hint = masked_hint(payload.value)
    record = SecretRecord(
        service_id=service.id,
        owner_id=current_user.id,
        name=payload.name,
        kind=payload.kind,
        encrypted_value=encrypted_value,
        masked_hint=hint,
        key_version="v1",
        current_version=1,
        rotation_due_at=due_at,
        last_rotated_at=now,
        force_rotation_after_reveal=payload.force_rotation_after_reveal,
        rotation_interval_days=payload.rotation_interval_days,
    )
    db.add(record)
    db.flush()
    db.add(
        SecretVersion(
            secret_id=record.id,
            version_number=1,
            encrypted_value=encrypted_value,
            masked_hint=hint,
            key_version=record.key_version,
            created_at=now,
            created_by_id=current_user.id,
            rotation_due_at=due_at,
            rotation_reason="Initial version",
        )
    )
    db.add(
        SecretAccessGrant(
            secret_id=record.id,
            employee_id=current_user.id,
            granted_by_id=current_user.id,
        )
    )
    audit(
        db,
        current_user,
        "vault.secret_created",
        "secret",
        record.id,
        f"Created secret {record.name}",
        {"service_id": service.id, "version_number": 1, "rotation_due_at": due_at},
    )
    db.commit()
    return get_visible_secret_or_404(db, current_user, record.id)


def get_secret_or_404(db: Session, secret_id: str) -> SecretRecord:
    record = db.scalar(select(SecretRecord).where(SecretRecord.id == secret_id).options(*secret_options()))
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")
    return record


def grant_allows_reveal(grant: SecretAccessGrant, record: SecretRecord, now: datetime) -> bool:
    if not grant.can_reveal:
        return False
    if as_utc(grant.expires_at) is not None and as_utc(grant.expires_at) <= now:
        return False
    if grant.max_reveals is not None and (grant.reveals_used or 0) >= grant.max_reveals:
        return False
    if grant.access_grant_id is None:
        return True
    access_grant = grant.access_grant
    if access_grant is None:
        return False
    if access_grant.status != GrantStatus.ACTIVE.value:
        return False
    if access_grant.employee_id != grant.employee_id or access_grant.service_id != record.service_id:
        return False
    expires_at = as_utc(access_grant.expires_at)
    return expires_at is None or expires_at > now


def get_reveal_grant(
    db: Session,
    user: Employee,
    record: SecretRecord,
    now: datetime | None = None,
) -> SecretAccessGrant | None:
    if user.role == UserRole.AUDITOR.value:
        return None
    current_time = now or datetime.now(timezone.utc)
    grant = db.scalar(
        select(SecretAccessGrant)
        .where(
            SecretAccessGrant.secret_id == record.id,
            SecretAccessGrant.employee_id == user.id,
            SecretAccessGrant.can_reveal.is_(True),
        )
        .options(joinedload(SecretAccessGrant.access_grant), joinedload(SecretAccessGrant.secret))
    )
    if grant is None or not grant_allows_reveal(grant, record, current_time):
        return None
    return grant


def can_reveal_secret(db: Session, user: Employee, record: SecretRecord) -> bool:
    return get_reveal_grant(db, user, record) is not None


def can_view_secret_without_grant(user: Employee, record: SecretRecord) -> bool:
    return is_admin(user) or record.owner_id == user.id or record.service.owner_id == user.id


def can_view_secret(db: Session, user: Employee, record: SecretRecord) -> bool:
    if can_view_secret_without_grant(user, record):
        return True
    return get_reveal_grant(db, user, record) is not None


def has_secret_grant(db: Session, user: Employee, record: SecretRecord) -> bool:
    return (
        db.scalar(
            select(SecretAccessGrant.id).where(
                SecretAccessGrant.secret_id == record.id,
                SecretAccessGrant.employee_id == user.id,
            )
        )
        is not None
    )


def can_rotate_secret(user: Employee, record: SecretRecord) -> bool:
    return is_admin(user) or record.service.owner_id == user.id


def decorate_secret(db: Session, user: Employee, record: SecretRecord) -> SecretRecord:
    record.current_version = record.current_version or 1
    record.rotation_required_reason = record.rotation_required_reason or ""
    record.force_rotation_after_reveal = bool(record.force_rotation_after_reveal)
    record.rotation_status = rotation_status(record)
    record.can_reveal = can_reveal_secret(db, user, record)
    record.can_rotate = can_rotate_secret(user, record)
    return record


def get_visible_secret_or_404(db: Session, user: Employee, secret_id: str) -> SecretRecord:
    record = get_secret_or_404(db, secret_id)
    if not can_view_secret(db, user, record):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")
    return decorate_secret(db, user, record)


@router.get("/secrets/{secret_id}/versions", response_model=list[SecretVersionOut])
def list_secret_versions(
    secret_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[SecretVersion]:
    record = get_visible_secret_or_404(db, current_user, secret_id)
    versions = list(
        db.scalars(
            select(SecretVersion)
            .where(SecretVersion.secret_id == record.id)
            .options(*secret_version_options())
            .order_by(SecretVersion.version_number.desc())
        )
    )
    for version in versions:
        version.is_current = version.version_number == (record.current_version or 1)
    return versions


@router.post("/secrets/{secret_id}/reveal", response_model=SecretRevealOut)
def reveal_secret(
    secret_id: str,
    payload: SecretRevealRequest,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> SecretRevealOut:
    record = get_secret_or_404(db, secret_id)
    now = datetime.now(timezone.utc)
    grant = get_reveal_grant(db, current_user, record, now)
    if grant is None:
        if not can_view_secret_without_grant(current_user, record) and not has_secret_grant(db, current_user, record):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Secret not found")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot reveal this secret")
    try:
        value = decrypt_secret(record.encrypted_value)
    except SecretDecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Secret cannot be decrypted with the current vault key. "
                "Rotate the secret or restore the correct VAULT_MASTER_KEY."
            ),
        ) from exc
    record.last_revealed_at = now
    grant.reveals_used = (grant.reveals_used or 0) + 1
    grant.last_revealed_at = now
    read_once_consumed = grant.max_reveals is not None and grant.reveals_used >= grant.max_reveals
    if record.force_rotation_after_reveal:
        record.rotation_required_at = now
        record.rotation_required_reason = "Rotation required after sensitive reveal"
    current_version = record.current_version or 1
    audit(
        db,
        current_user,
        "vault.secret_revealed",
        "secret",
        record.id,
        f"Revealed secret {record.name}",
        {
            "reason": payload.reason,
            "service_id": record.service_id,
            "version_number": current_version,
            "grant_id": grant.id,
            "access_grant_id": grant.access_grant_id,
            "lease_expires_at": grant.expires_at,
            "read_once_consumed": read_once_consumed,
        },
    )
    db.commit()
    return SecretRevealOut(
        id=record.id,
        value=value,
        revealed_at=now,
        current_version=current_version,
        lease_expires_at=grant.expires_at,
        read_once_consumed=read_once_consumed,
        rotation_required=rotation_required(record, now),
    )


@router.post("/secrets/{secret_id}/rotate", response_model=SecretOut)
def rotate_secret(
    secret_id: str,
    payload: SecretRotate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> SecretRecord:
    record = get_visible_secret_or_404(db, current_user, secret_id)
    ensure_can_manage_service(current_user, record.service)
    now = datetime.now(timezone.utc)
    latest_version = db.scalar(
        select(func.max(SecretVersion.version_number)).where(SecretVersion.secret_id == record.id)
    )
    next_version = max(record.current_version or 1, latest_version or 1) + 1
    due_at = (
        payload.rotation_due_at
        if "rotation_due_at" in payload.model_fields_set
        else rotation_due_from_interval(None, record.rotation_interval_days, now)
    )
    encrypted_value = encrypt_secret(payload.value)
    hint = masked_hint(payload.value)
    record.encrypted_value = encrypted_value
    record.masked_hint = hint
    record.rotation_due_at = due_at
    record.rotation_required_at = None
    record.rotation_required_reason = ""
    record.current_version = next_version
    record.last_rotated_at = now
    db.add(
        SecretVersion(
            secret_id=record.id,
            version_number=next_version,
            encrypted_value=encrypted_value,
            masked_hint=hint,
            key_version=record.key_version or "v1",
            created_at=now,
            created_by_id=current_user.id,
            rotation_due_at=due_at,
            rotation_reason=payload.reason,
        )
    )
    audit(
        db,
        current_user,
        "vault.secret_rotated",
        "secret",
        record.id,
        f"Rotated secret {record.name}",
        {
            "service_id": record.service_id,
            "version_number": next_version,
            "rotation_due_at": due_at,
            "reason": payload.reason,
        },
    )
    db.commit()
    return get_visible_secret_or_404(db, current_user, record.id)

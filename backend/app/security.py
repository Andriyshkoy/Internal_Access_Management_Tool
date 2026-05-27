from __future__ import annotations

import base64
import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import bind_audit_auth_context
from app.config import get_settings
from app.db import get_db
from app.models import AuthSession, Employee, EmployeeStatus, UserRole, utcnow

bearer = HTTPBearer(auto_error=False)


class SecretDecryptionError(ValueError):
    pass


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    iterations = 260_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, iterations, salt, expected = encoded_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            base64.b64decode(salt),
            int(iterations),
        )
        return hmac.compare_digest(base64.b64encode(digest).decode(), expected)
    except ValueError:
        return False


def token_expires_at() -> datetime:
    settings = get_settings()
    return datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)


def create_access_token(
    subject: str,
    extra: dict[str, Any] | None = None,
    expires_at: datetime | None = None,
) -> str:
    settings = get_settings()
    expires_at = expires_at or token_expires_at()
    payload = {"sub": subject, "exp": expires_at, **(extra or {})}
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, get_settings().jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc


def normalize_datetime(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def require_active_session(
    payload: dict[str, Any],
    db: Session,
) -> AuthSession:
    session_id = payload.get("sid")
    if not session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session token required")
    auth_session = db.get(AuthSession, session_id)
    if auth_session is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session not found")
    if auth_session.employee_id != payload.get("sub"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session subject mismatch")
    if auth_session.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session revoked")
    if normalize_datetime(auth_session.expires_at) <= utcnow():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")
    bind_audit_auth_context(db, auth_session)
    return auth_session


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> Employee:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    payload = decode_access_token(credentials.credentials)
    require_active_session(payload, db)
    user_id = payload.get("sub")
    user = db.scalar(select(Employee).where(Employee.id == user_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if user.status != EmployeeStatus.ACTIVE.value:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not active")
    return user


def get_current_auth_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> AuthSession:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    payload = decode_access_token(credentials.credentials)
    auth_session = require_active_session(payload, db)
    return auth_session


def require_roles(*roles: UserRole):
    allowed = {role.value for role in roles}

    def dependency(user: Employee = Depends(get_current_user)) -> Employee:
        if user.role not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return user

    return dependency


def is_admin(user: Employee) -> bool:
    return user.role == UserRole.SECURITY_ADMIN.value


def is_auditor(user: Employee) -> bool:
    return user.role == UserRole.AUDITOR.value


def derive_fernet(master_key: str | None = None) -> Fernet:
    raw_key = (master_key or get_settings().vault_master_key).encode()
    digest = hashlib.sha256(raw_key).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(value: str) -> str:
    return derive_fernet().encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    try:
        return derive_fernet().decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise SecretDecryptionError("Secret cannot be decrypted with the current vault key") from exc


def masked_hint(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:3]}...{value[-4:]}"

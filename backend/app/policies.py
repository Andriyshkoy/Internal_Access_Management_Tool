from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import Employee, Service, UserRole


def can_manage_service(user: Employee, service: Service) -> bool:
    return user.role == UserRole.SECURITY_ADMIN.value or service.owner_id == user.id


def ensure_can_manage_service(user: Employee, service: Service) -> None:
    if not can_manage_service(user, service):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot manage this service")


def ensure_lifecycle_operator(user: Employee) -> None:
    if user.role not in {UserRole.SECURITY_ADMIN.value, UserRole.HR.value}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Lifecycle access required")


def ensure_write_actor(user: Employee) -> None:
    if user.role == UserRole.AUDITOR.value:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Auditor is read-only")


def get_service_or_404(db: Session, service_id: str) -> Service:
    service = db.get(Service, service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service not found")
    return service

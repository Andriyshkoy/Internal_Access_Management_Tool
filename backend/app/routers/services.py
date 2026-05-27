from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import audit
from app.db import get_db
from app.models import Employee, MockConnectorRun, Service, UserRole
from app.policies import ensure_can_manage_service, get_service_or_404
from app.schemas import ConnectorRunOut, ServiceOut
from app.security import get_current_user, require_roles

router = APIRouter(tags=["services"])


@router.get("/services", response_model=list[ServiceOut])
def list_services(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[Service]:
    del current_user
    result = db.execute(
        select(Service)
        .options(
            joinedload(Service.owner).joinedload(Employee.department),
            joinedload(Service.access_levels),
        )
        .order_by(Service.name)
    )
    return list(result.unique().scalars())


@router.get("/services/{service_id}", response_model=ServiceOut)
def get_service(
    service_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> Service:
    del current_user
    service = db.scalar(
        select(Service)
        .where(Service.id == service_id)
        .options(
            joinedload(Service.owner).joinedload(Employee.department),
            joinedload(Service.access_levels),
        )
    )
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service not found")
    return service


@router.get("/connectors", response_model=list[ConnectorRunOut])
def list_connectors(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[MockConnectorRun]:
    del current_user
    result = db.execute(
        select(MockConnectorRun)
        .options(
            joinedload(MockConnectorRun.service)
            .joinedload(Service.owner)
            .joinedload(Employee.department),
            joinedload(MockConnectorRun.service).joinedload(Service.access_levels),
        )
        .order_by(MockConnectorRun.last_synced_at.desc())
    )
    return list(result.unique().scalars())


@router.post("/connectors/{service_id}/sync", response_model=ConnectorRunOut)
def sync_connector(
    service_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.SERVICE_OWNER)),
) -> MockConnectorRun:
    service = get_service_or_404(db, service_id)
    ensure_can_manage_service(current_user, service)
    run = db.scalar(select(MockConnectorRun).where(MockConnectorRun.service_id == service_id))
    if run is None:
        run = MockConnectorRun(service_id=service_id)
        db.add(run)
    run.status = "healthy"
    run.message = "Mock sync completed"
    run.pending_actions = []
    run.last_synced_at = datetime.now(timezone.utc)
    audit(db, current_user, "connector.synced", "service", service.id, f"Synced {service.name}")
    db.commit()
    db.refresh(run)
    return run

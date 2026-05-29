from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app import access_revocation_requests
from app.access_grants import scope_access_grants
from app.db import get_db
from app.models import AccessGrant, AccessRevocationRequest, Employee, Service
from app.schemas import (
    AccessRevocationRequestCreate,
    AccessRevocationRequestDecision,
    AccessRevocationRequestExecute,
    AccessRevocationRequestOut,
)
from app.security import get_current_user

router = APIRouter(prefix="/access-revocation-requests", tags=["access revocations"])


@router.get("", response_model=list[AccessRevocationRequestOut])
def list_access_revocation_requests(
    status_filter: str | None = Query(default=None, alias="status"),
    reason: str | None = None,
    source: str | None = None,
    mine: bool = False,
    grant_id: str | None = None,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[AccessRevocationRequest]:
    statement = access_revocation_requests.scope_revocation_requests(
        select(AccessRevocationRequest),
        current_user,
    ).options(*access_revocation_requests.request_options())
    if status_filter:
        statement = statement.where(AccessRevocationRequest.status == status_filter)
    if reason:
        statement = statement.where(AccessRevocationRequest.reason_code == reason)
    if source:
        statement = statement.where(AccessRevocationRequest.source == source)
    if grant_id:
        statement = statement.where(AccessRevocationRequest.access_grant_id == grant_id)
    if mine:
        statement = statement.where(
            (AccessRevocationRequest.requester_id == current_user.id)
            | (AccessRevocationRequest.employee_id == current_user.id)
        )
    result = db.execute(statement.order_by(AccessRevocationRequest.created_at.desc()))
    return list(result.unique().scalars())


@router.get("/{request_id}", response_model=AccessRevocationRequestOut)
def get_access_revocation_request(
    request_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    return access_revocation_requests.get_request_or_404(db, request_id, current_user)


@router.post("", response_model=AccessRevocationRequestOut)
def create_access_revocation_request(
    payload: AccessRevocationRequestCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    grant = db.scalar(
        scope_access_grants(select(AccessGrant), current_user)
        .where(AccessGrant.id == payload.grant_id)
        .options(
            joinedload(AccessGrant.employee).joinedload(Employee.department),
            joinedload(AccessGrant.service).joinedload(Service.owner).joinedload(Employee.department),
            joinedload(AccessGrant.access_level),
        )
    )
    if grant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Access grant not found")
    request = access_revocation_requests.create_revocation_request(
        db,
        grant=grant,
        actor=current_user,
        reason_code=payload.reason_code.value,
        reason_note=payload.reason_note,
        suppress_target_notification=payload.suppress_target_notification,
        emergency=payload.emergency,
    )
    db.commit()
    return access_revocation_requests.get_request_or_404(db, request.id, current_user)


@router.post("/{request_id}/approve", response_model=AccessRevocationRequestOut)
def approve_access_revocation_request(
    request_id: str,
    payload: AccessRevocationRequestDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    request = access_revocation_requests.get_request_or_404(db, request_id, current_user)
    access_revocation_requests.approve_request(db, request, current_user, note=payload.note)
    db.commit()
    return access_revocation_requests.get_request_or_404(db, request_id, current_user)


@router.post("/{request_id}/reject", response_model=AccessRevocationRequestOut)
def reject_access_revocation_request(
    request_id: str,
    payload: AccessRevocationRequestDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    request = access_revocation_requests.get_request_or_404(db, request_id, current_user)
    access_revocation_requests.reject_request(db, request, current_user, note=payload.note)
    db.commit()
    return access_revocation_requests.get_request_or_404(db, request_id, current_user)


@router.post("/{request_id}/cancel", response_model=AccessRevocationRequestOut)
def cancel_access_revocation_request(
    request_id: str,
    payload: AccessRevocationRequestDecision,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    request = access_revocation_requests.get_request_or_404(db, request_id, current_user)
    access_revocation_requests.cancel_request(db, request, current_user, note=payload.note)
    db.commit()
    return access_revocation_requests.get_request_or_404(db, request_id, current_user)


@router.post("/{request_id}/execute", response_model=AccessRevocationRequestOut)
def execute_access_revocation_request(
    request_id: str,
    payload: AccessRevocationRequestExecute,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> AccessRevocationRequest:
    request = access_revocation_requests.get_request_or_404(db, request_id, current_user)
    access_revocation_requests.execute_request(
        db,
        request,
        current_user,
        evidence_note=payload.evidence_note,
        external_reference=payload.external_reference,
    )
    db.commit()
    return access_revocation_requests.get_request_or_404(db, request_id, current_user)

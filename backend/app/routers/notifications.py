from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.db import get_db
from app.models import Employee, Notification, NotificationDelivery, UserRole
from app.schemas import (
    NotificationDeliveryOut,
    NotificationOut,
    NotificationReadAllOut,
    NotificationUnreadCountOut,
)
from app.security import get_current_user, require_roles

router = APIRouter(tags=["notifications"])


def notification_options():
    return (joinedload(Notification.actor).joinedload(Employee.department),)


@router.get("/notifications", response_model=list[NotificationOut])
def list_notifications(
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[Notification]:
    statement = (
        select(Notification)
        .where(Notification.recipient_id == current_user.id)
        .options(*notification_options())
        .order_by(Notification.created_at.desc())
        .limit(limit)
    )
    if unread_only:
        statement = statement.where(Notification.read_at.is_(None))
    result = db.execute(statement)
    return list(result.unique().scalars())


@router.get("/notifications/unread-count", response_model=NotificationUnreadCountOut)
def unread_count(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> NotificationUnreadCountOut:
    count = db.scalar(
        select(func.count())
        .select_from(Notification)
        .where(Notification.recipient_id == current_user.id, Notification.read_at.is_(None))
    )
    return NotificationUnreadCountOut(unread_count=int(count or 0))


@router.post("/notifications/read-all", response_model=NotificationReadAllOut)
def read_all_notifications(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> NotificationReadAllOut:
    notifications = list(
        db.scalars(
            select(Notification).where(
                Notification.recipient_id == current_user.id,
                Notification.read_at.is_(None),
            )
        )
    )
    now = datetime.now(timezone.utc)
    for notification in notifications:
        notification.read_at = now
    db.commit()
    return NotificationReadAllOut(updated=len(notifications), unread_count=0)


@router.post("/notifications/{notification_id}/read", response_model=NotificationOut)
def read_notification(
    notification_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> Notification:
    notification = db.scalar(
        select(Notification)
        .where(
            Notification.id == notification_id,
            Notification.recipient_id == current_user.id,
        )
        .options(*notification_options())
    )
    if notification is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    if notification.read_at is None:
        notification.read_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(notification)
    return notification


@router.get("/notification-deliveries", response_model=list[NotificationDeliveryOut])
def list_notification_deliveries(
    limit: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.AUDITOR)),
) -> list[NotificationDelivery]:
    del current_user
    result = db.execute(
        select(NotificationDelivery)
        .order_by(NotificationDelivery.created_at.desc())
        .limit(limit)
    )
    return list(result.scalars())

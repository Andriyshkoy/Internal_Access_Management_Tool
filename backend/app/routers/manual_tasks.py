from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import manual_tasks
from app.db import get_db
from app.models import (
    Employee,
    ManualTask,
    ManualTaskPriority,
    ManualTaskStatus,
    ManualTaskType,
)
from app.schemas import (
    ManualTaskCancel,
    ManualTaskComplete,
    ManualTaskEscalate,
    ManualTaskOut,
    ManualTaskReject,
)
from app.security import get_current_user

router = APIRouter(prefix="/manual-tasks", tags=["manual tasks"])


@router.get("", response_model=list[ManualTaskOut])
def list_manual_tasks(
    status_filter: ManualTaskStatus | None = Query(default=None, alias="status"),
    task_type: ManualTaskType | None = Query(default=None, alias="type"),
    assignee_id: str | None = Query(default=None, alias="assignee"),
    priority: ManualTaskPriority | None = None,
    overdue: bool = False,
    mine: bool = False,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[ManualTask]:
    statement = manual_tasks.scope_manual_tasks(select(ManualTask), current_user).options(
        *manual_tasks.manual_task_options()
    )
    if status_filter is not None:
        statement = statement.where(ManualTask.status == status_filter.value)
    if task_type is not None:
        statement = statement.where(ManualTask.task_type == task_type.value)
    if assignee_id:
        statement = statement.where(ManualTask.assignee_id == assignee_id)
    if priority is not None:
        statement = statement.where(ManualTask.priority == priority.value)
    if overdue:
        statement = statement.where(
            ManualTask.status.in_(manual_tasks.ACTIONABLE_TASK_STATUSES),
            ManualTask.due_at.is_not(None),
            ManualTask.due_at < manual_tasks.utc_now(),
        )
    if mine:
        statement = statement.where(ManualTask.assignee_id == current_user.id)
    result = db.execute(statement.order_by(ManualTask.created_at.desc()))
    return list(result.unique().scalars())


@router.get("/{task_id}", response_model=ManualTaskOut)
def get_manual_task(
    task_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ManualTask:
    return manual_tasks.get_task_or_404(db, task_id, current_user)


@router.post("/{task_id}/complete", response_model=ManualTaskOut)
def complete_manual_task(
    task_id: str,
    payload: ManualTaskComplete,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ManualTask:
    task = manual_tasks.get_task_or_404(db, task_id, current_user)
    manual_tasks.complete_task(
        db,
        task,
        current_user,
        evidence_note=payload.evidence_note,
        external_reference=payload.external_reference,
    )
    manual_tasks.commit_manual_task_mutation(db)
    return manual_tasks.get_task_or_404(db, task_id, current_user)


@router.post("/{task_id}/reject", response_model=ManualTaskOut)
def reject_manual_task(
    task_id: str,
    payload: ManualTaskReject,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ManualTask:
    task = manual_tasks.get_task_or_404(db, task_id, current_user)
    manual_tasks.reject_task(
        db,
        task,
        current_user,
        evidence_note=payload.evidence_note,
        external_reference=payload.external_reference,
    )
    manual_tasks.commit_manual_task_mutation(db)
    return manual_tasks.get_task_or_404(db, task_id, current_user)


@router.post("/{task_id}/escalate", response_model=ManualTaskOut)
def escalate_manual_task(
    task_id: str,
    payload: ManualTaskEscalate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ManualTask:
    task = manual_tasks.get_task_or_404(db, task_id, current_user)
    manual_tasks.escalate_task(
        db,
        task,
        current_user,
        escalation_reason=payload.escalation_reason,
        external_reference=payload.external_reference,
    )
    manual_tasks.commit_manual_task_mutation(db)
    return manual_tasks.get_task_or_404(db, task_id, current_user)


@router.post("/{task_id}/cancel", response_model=ManualTaskOut)
def cancel_manual_task(
    task_id: str,
    payload: ManualTaskCancel,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ManualTask:
    task = manual_tasks.get_task_or_404(db, task_id, current_user)
    manual_tasks.cancel_task(
        db,
        task,
        current_user,
        evidence_note=payload.evidence_note,
        external_reference=payload.external_reference,
    )
    manual_tasks.commit_manual_task_mutation(db)
    return manual_tasks.get_task_or_404(db, task_id, current_user)

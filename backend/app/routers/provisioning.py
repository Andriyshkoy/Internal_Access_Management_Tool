from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Employee, ProvisioningJob
from app.provisioning import (
    commit_provisioning_mutation,
    complete_provisioning_job,
    get_visible_job_or_404,
    provisioning_job_options,
    run_provisioning_job,
    scope_provisioning_jobs,
)
from app.schemas import ProvisioningJobOut
from app.security import get_current_user

router = APIRouter(prefix="/provisioning-jobs", tags=["provisioning"])


@router.get("", response_model=list[ProvisioningJobOut])
def list_provisioning_jobs(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[ProvisioningJob]:
    result = db.execute(
        scope_provisioning_jobs(select(ProvisioningJob), current_user)
        .options(*provisioning_job_options())
        .order_by(ProvisioningJob.created_at.desc())
    )
    return list(result.unique().scalars())


@router.get("/{job_id}", response_model=ProvisioningJobOut)
def get_provisioning_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ProvisioningJob:
    return get_visible_job_or_404(db, job_id, current_user)


@router.post("/{job_id}/run", response_model=ProvisioningJobOut)
def run_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ProvisioningJob:
    job = get_visible_job_or_404(db, job_id, current_user)
    run_provisioning_job(db, job, current_user)
    commit_provisioning_mutation(db)
    return get_visible_job_or_404(db, job_id, current_user)


@router.post("/{job_id}/complete", response_model=ProvisioningJobOut)
def complete_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> ProvisioningJob:
    job = get_visible_job_or_404(db, job_id, current_user)
    complete_provisioning_job(db, job, current_user)
    commit_provisioning_mutation(db)
    return get_visible_job_or_404(db, job_id, current_user)

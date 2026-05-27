from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.audit import audit
from app.db import get_db
from app.models import Department, Employee, UserRole
from app.schemas import EmployeeCreate, EmployeeOut
from app.security import get_current_user, hash_password, require_roles

router = APIRouter(prefix="/employees", tags=["employees"])

HR_ASSIGNABLE_ROLES = {UserRole.EMPLOYEE.value}


@router.get("", response_model=list[EmployeeOut])
def list_employees(
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> list[Employee]:
    del current_user
    return list(
        db.scalars(select(Employee).options(joinedload(Employee.department)).order_by(Employee.full_name))
    )


@router.post("", response_model=EmployeeOut)
def create_employee(
    payload: EmployeeCreate,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(require_roles(UserRole.SECURITY_ADMIN, UserRole.HR)),
) -> Employee:
    if db.scalar(select(Employee).where(Employee.email == payload.email.lower())):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")
    if payload.department_id and db.get(Department, payload.department_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Department not found")
    if payload.manager_id and db.get(Employee, payload.manager_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Manager not found")
    role = payload.role.value
    if current_user.role != UserRole.SECURITY_ADMIN.value and role not in HR_ASSIGNABLE_ROLES:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cannot assign non-employee role")
    employee = Employee(
        full_name=payload.full_name,
        email=payload.email.lower(),
        title=payload.title,
        role=role,
        department_id=payload.department_id,
        manager_id=payload.manager_id,
        password_hash=hash_password(payload.password),
    )
    db.add(employee)
    db.flush()
    audit(db, current_user, "employee.created", "employee", employee.id, f"Created {employee.email}")
    db.commit()
    db.refresh(employee)
    return employee


@router.get("/{employee_id}", response_model=EmployeeOut)
def get_employee(
    employee_id: str,
    db: Session = Depends(get_db),
    current_user: Employee = Depends(get_current_user),
) -> Employee:
    del current_user
    employee = db.scalar(
        select(Employee).where(Employee.id == employee_id).options(joinedload(Employee.department))
    )
    if employee is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Employee not found")
    return employee

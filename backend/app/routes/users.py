from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.audit import audit
from app.auth import Admin
from app.db import DB
from app.models import User
from app.queries import PageParams, get_or_404, paginate
from app.schemas import Page, Role, RoleUpdate, UserOut

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("", response_model=Page[UserOut])
def list_users(db: DB, admin: Admin, params: PageParams, role: Role | None = None):
    stmt = select(User).order_by(User.id)
    if role:
        stmt = stmt.where(User.role == role)
    return paginate(db, stmt, params, lambda r: UserOut.model_validate(r.User))


@router.patch("/{user_id}/role", response_model=UserOut)
def change_role(user_id: int, body: RoleUpdate, db: DB, admin: Admin):
    user = get_or_404(db, User, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Admins cannot change their own role")
    previous, user.role = user.role, body.role
    audit(db, admin.id, "user.role_changed", "user", user.id, previous=previous, role=body.role)
    db.commit()
    return UserOut.model_validate(user)

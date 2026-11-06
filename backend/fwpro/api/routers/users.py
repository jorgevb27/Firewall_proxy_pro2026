from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.api.deps import client_ip, get_session, require
from fwpro.audit import service as audit
from fwpro.database.models import User
from fwpro.security.passwords import hash_password
from fwpro.security.rbac import Role

router = APIRouter(prefix="/api/users", tags=["users"])
Manage = Depends(require("users:manage"))


class UserOut(BaseModel):
    id: int
    username: str
    full_name: str
    role: Role
    is_active: bool
    mfa_enabled: bool = False


class UserCreate(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.\-]{3,64}$")
    full_name: str = Field(default="", max_length=128)
    password: str = Field(min_length=12, max_length=256)
    role: Role


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, min_length=12, max_length=256)
    role: Role | None = None
    is_active: bool | None = None


def _out(u: User) -> UserOut:
    return UserOut(id=u.id, username=u.username, full_name=u.full_name, role=Role(u.role), is_active=u.is_active,
                   mfa_enabled=bool(u.mfa_enabled))


@router.get("", response_model=list[UserOut])
def list_users(_: User = Manage, session: Session = Depends(get_session)):
    return [_out(u) for u in session.scalars(select(User).order_by(User.id))]


@router.post("", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, request: Request, me: User = Manage, session: Session = Depends(get_session)):
    if session.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(status.HTTP_409_CONFLICT, "username already exists")
    user = User(username=body.username, full_name=body.full_name, password_hash=hash_password(body.password), role=body.role.value)
    session.add(user)
    session.flush()
    audit.record(session, username=me.username, source_ip=client_ip(request), action="user.create",
                 target=f"user:{user.username}", after={"role": user.role})
    session.commit()
    return _out(user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserUpdate, request: Request, me: User = Manage, session: Session = Depends(get_session)):
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    if user.id == me.id and (body.role not in (None, Role(me.role)) or body.is_active is False):
        raise HTTPException(status.HTTP_409_CONFLICT, "you cannot demote or disable yourself")
    before = {"role": user.role, "is_active": user.is_active}
    if body.full_name is not None:
        user.full_name = body.full_name
    if body.role is not None:
        user.role = body.role.value
    if body.is_active is not None:
        user.is_active = body.is_active
    if body.password is not None:
        user.password_hash = hash_password(body.password)
    if body.password is not None or body.role is not None or body.is_active is False:
        user.token_version += 1  # invalidate existing sessions
    audit.record(session, username=me.username, source_ip=client_ip(request), action="user.update",
                 target=f"user:{user.username}", before=before,
                 after={"role": user.role, "is_active": user.is_active, "password_changed": body.password is not None})
    session.commit()
    return _out(user)

@router.post("/{user_id}/mfa/reset", response_model=UserOut)
def reset_mfa(user_id: int, request: Request, me: User = Manage, session: Session = Depends(get_session)):
    """Lost authenticator: remove the user's MFA so they can enroll again (they keep their password)."""
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    user.mfa_enabled, user.mfa_secret_enc, user.mfa_recovery, user.mfa_last_step = False, None, [], None
    user.token_version += 1
    audit.record(session, username=me.username, source_ip=client_ip(request), action="user.mfa_reset", target=f"user:{user.username}")
    session.commit()
    return _out(user)

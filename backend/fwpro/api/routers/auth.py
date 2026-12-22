from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.api.deps import AppContext, client_ip, ctx, current_user, decode_claims, enrolling_user, get_session
from fwpro.audit import service as audit
from fwpro.core.events import Event, Severity
from fwpro.core.secretbox import SecretBoxError
from fwpro.database.models import User
from fwpro.security import policy, totp
from fwpro.security.passwords import DUMMY_HASH, MIN_PASSWORD_LENGTH, hash_password, verify_password
from fwpro.security.tokens import ENROLL, MFA, create_token

router = APIRouter(prefix="/api/auth", tags=["auth"])

MFA_STEP_TTL_MIN = 5
ENROLL_TTL_MIN = 15


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    """Exactly one of: a session (access_token), a second step (mfa_token), or a session limited to
    enrolling MFA (enroll_token) when the security policy requires it."""

    access_token: str | None = None
    token_type: str = "bearer"
    expires_in: int
    role: str
    mfa_required: bool = False
    mfa_token: str | None = None
    enroll_required: bool = False
    enroll_token: str | None = None


class Me(BaseModel):
    id: int
    username: str
    full_name: str
    role: str
    mfa_enabled: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _fail(session: Session, user: User, ip: str | None, c: AppContext, what: str) -> None:
    """Shared by the password and the MFA step: both count towards the account lockout."""
    user.failed_logins += 1
    detail = f"{what}: failed attempt {user.failed_logins}"
    if user.failed_logins >= c.settings.login_max_failures:
        user.locked_until = _now() + timedelta(minutes=c.settings.login_lock_minutes)
        user.failed_logins = 0
        detail = f"{what}: account locked after repeated failures"
        c.bus.publish(Event(type="auth.locked", severity=Severity.HIGH, source="api", user=user.username, ip=ip,
                            description=f"Cuenta {user.username} bloqueada por intentos fallidos"))
    audit.record(session, username=user.username, source_ip=ip, action="auth.login", target="user", result="failure", detail=detail)
    session.commit()


def _locked(user: User) -> bool:
    lu = user.locked_until
    if lu is not None and lu.tzinfo is None:
        lu = lu.replace(tzinfo=timezone.utc)
    return bool(lu and lu > _now())


def _session_token(c: AppContext, user: User) -> TokenResponse:
    ttl = c.settings.jwt_ttl_minutes
    token = create_token(c.settings.jwt_secret.get_secret_value(), user_id=user.id, role=user.role,
                         token_version=user.token_version, ttl_minutes=ttl)
    return TokenResponse(access_token=token, expires_in=ttl * 60, role=user.role)


def _token(c: AppContext, user: User, typ: str, ttl: int) -> str:
    return create_token(c.settings.jwt_secret.get_secret_value(), user_id=user.id, role=user.role,
                        token_version=user.token_version, ttl_minutes=ttl, typ=typ)


@router.post("/login", response_model=TokenResponse, response_model_exclude_none=True)
def login(body: LoginRequest, request: Request, session: Session = Depends(get_session), c: AppContext = Depends(ctx)):
    ip = client_ip(request)
    user = session.scalar(select(User).where(User.username == body.username))
    denied = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")

    if user is None:
        verify_password(body.password, DUMMY_HASH)  # constant time: no username enumeration
        audit.record(session, username=body.username, source_ip=ip, action="auth.login", target="user", result="failure")
        session.commit()
        raise denied

    if _locked(user):
        audit.record(session, username=user.username, source_ip=ip, action="auth.login", target="user",
                     result="denied", detail="account locked")
        session.commit()
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked")

    if not user.is_active or not verify_password(body.password, user.password_hash):
        _fail(session, user, ip, c, "password")
        raise denied

    if user.mfa_enabled:  # password right: the session needs the second factor
        audit.record(session, username=user.username, source_ip=ip, action="auth.password_ok", target="user", detail="awaiting MFA")
        session.commit()
        return TokenResponse(expires_in=MFA_STEP_TTL_MIN * 60, role=user.role, mfa_required=True,
                             mfa_token=_token(c, user, MFA, MFA_STEP_TTL_MIN))

    user.failed_logins = 0
    user.locked_until = None
    user.last_login = _now()
    if policy.mfa_required(session, user.role):
        audit.record(session, username=user.username, source_ip=ip, action="auth.login", target="user", detail="MFA enrollment required")
        session.commit()
        return TokenResponse(expires_in=ENROLL_TTL_MIN * 60, role=user.role, enroll_required=True,
                             enroll_token=_token(c, user, ENROLL, ENROLL_TTL_MIN))
    audit.record(session, username=user.username, source_ip=ip, action="auth.login", target="user")
    session.commit()
    return _session_token(c, user)


class MfaVerify(BaseModel):
    mfa_token: str = Field(max_length=2048)
    code: str = Field(min_length=6, max_length=16)  # 6-digit TOTP or a recovery code (xxxxx-xxxxx)


def _check_code(c: AppContext, user: User, code: str) -> str | None:
    """Returns 'totp' / 'recovery' when the code is valid (and consumes it), else None."""
    if user.mfa_secret_enc is None:
        return None
    clean = code.strip().replace(" ", "")
    if clean.isdigit():
        try:
            secret = c.box.decrypt(user.mfa_secret_enc)
        except SecretBoxError:
            return None
        step = totp.verify(secret, clean, last_step=user.mfa_last_step)
        if step is None:
            return None
        user.mfa_last_step = step
        return "totp"
    h = totp.hash_recovery(clean)
    if h in (user.mfa_recovery or []):
        user.mfa_recovery = [x for x in user.mfa_recovery if x != h]
        return "recovery"
    return None


@router.post("/mfa/verify", response_model=TokenResponse, response_model_exclude_none=True)
def mfa_verify(body: MfaVerify, request: Request, session: Session = Depends(get_session), c: AppContext = Depends(ctx)):
    ip = client_ip(request)
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired MFA step")
    try:
        claims = decode_claims(c, body.mfa_token, MFA)
        user = session.get(User, int(claims["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError):
        raise unauthorized from None
    if user is None or not user.is_active or claims.get("tv") != user.token_version or not user.mfa_enabled:
        raise unauthorized
    if _locked(user):
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked")
    method = _check_code(c, user, body.code)
    if method is None:
        _fail(session, user, ip, c, "mfa")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid code")
    user.failed_logins = 0
    user.locked_until = None
    user.last_login = _now()
    detail = "mfa totp" if method == "totp" else f"mfa recovery code ({len(user.mfa_recovery)} left)"
    audit.record(session, username=user.username, source_ip=ip, action="auth.login", target="user", detail=detail)
    session.commit()
    return _session_token(c, user)


@router.get("/me", response_model=Me)
def me(user: User = Depends(current_user)):
    return Me(id=user.id, username=user.username, full_name=user.full_name, role=user.role, mfa_enabled=user.mfa_enabled)


@router.post("/logout-all", status_code=204)
def logout_all(request: Request, user: User = Depends(current_user), session: Session = Depends(get_session)):
    """Revoke every token issued to the current user."""
    db_user = session.get(User, user.id)
    db_user.token_version += 1
    audit.record(session, username=user.username, source_ip=client_ip(request), action="auth.logout_all", target="user")
    session.commit()


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


@router.post("/password", response_model=TokenResponse, response_model_exclude_none=True)
def change_password(body: PasswordChange, request: Request, user: User = Depends(current_user),
                    session: Session = Depends(get_session), c: AppContext = Depends(ctx)):
    """Change the own password. Every other session ends; this one continues with the returned token."""
    ip = client_ip(request)
    db_user = session.get(User, user.id)
    if _locked(db_user):
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked")
    if not verify_password(body.current_password, db_user.password_hash):
        _fail(session, db_user, ip, c, "password change")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid current password")
    if body.new_password == body.current_password:
        raise HTTPException(status.HTTP_409_CONFLICT, "the new password must be different")
    db_user.password_hash = hash_password(body.new_password)
    db_user.failed_logins = 0
    db_user.token_version += 1
    audit.record(session, username=db_user.username, source_ip=ip, action="auth.password_change", target="user")
    session.commit()
    return _session_token(c, db_user)


# ---------------------------------------------------------------------------- MFA self-service


@router.get("/mfa")
def mfa_status(user: User = Depends(enrolling_user), session: Session = Depends(get_session)) -> dict:
    return {"enabled": user.mfa_enabled, "required": policy.mfa_required(session, user.role),
            "recovery_codes_left": len(user.mfa_recovery or []) if user.mfa_enabled else 0}


@router.post("/mfa/setup")
def mfa_setup(request: Request, user: User = Depends(enrolling_user), session: Session = Depends(get_session),
              c: AppContext = Depends(ctx)) -> dict:
    """Start (or restart) enrollment: a new secret, pending until a first code is confirmed."""
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already enabled; disable it first")
    secret = totp.new_secret()
    user.mfa_secret_enc = c.box.encrypt(secret)
    user.mfa_last_step = None
    audit.record(session, username=user.username, source_ip=client_ip(request), action="auth.mfa_setup", target="user")
    session.commit()
    uri = totp.provisioning_uri(secret, user.username)
    return {"secret": secret, "uri": uri, "qr_svg": totp.qr_svg(uri)}


class CodeBody(BaseModel):
    code: str = Field(min_length=6, max_length=16)


@router.post("/mfa/enable")
def mfa_enable(body: CodeBody, request: Request, user: User = Depends(enrolling_user), session: Session = Depends(get_session),
               c: AppContext = Depends(ctx)) -> dict:
    if user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already enabled")
    if user.mfa_secret_enc is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "call /api/auth/mfa/setup first")
    if _check_code(c, user, body.code) != "totp":
        session.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid code: check the device clock and try the next code")
    codes = totp.new_recovery_codes()
    user.mfa_enabled = True
    user.mfa_recovery = [totp.hash_recovery(x) for x in codes]
    user.token_version += 1  # every previous session (and the enrollment token) ends here
    audit.record(session, username=user.username, source_ip=client_ip(request), action="auth.mfa_enable", target="user")
    session.commit()
    return {"recovery_codes": codes, "session": _session_token(c, user).model_dump(exclude_none=True)}


class DisableBody(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=16)


@router.post("/mfa/disable", status_code=204)
def mfa_disable(body: DisableBody, request: Request, user: User = Depends(current_user), session: Session = Depends(get_session),
                c: AppContext = Depends(ctx)) -> None:
    if policy.mfa_required(session, user.role):
        raise HTTPException(status.HTTP_409_CONFLICT, "the security policy requires MFA for your role")
    if not user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is not enabled")
    if not verify_password(body.password, user.password_hash) or _check_code(c, user, body.code) is None:
        _fail(session, user, client_ip(request), c, "mfa disable")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid password or code")
    user.mfa_enabled, user.mfa_secret_enc, user.mfa_recovery, user.mfa_last_step = False, None, [], None
    user.token_version += 1
    audit.record(session, username=user.username, source_ip=client_ip(request), action="auth.mfa_disable", target="user")
    session.commit()


@router.post("/mfa/recovery-codes")
def mfa_new_recovery(body: CodeBody, request: Request, user: User = Depends(current_user), session: Session = Depends(get_session),
                     c: AppContext = Depends(ctx)) -> dict:
    if not user.mfa_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is not enabled")
    if _check_code(c, user, body.code) != "totp":
        _fail(session, user, client_ip(request), c, "mfa recovery codes")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid code")
    codes = totp.new_recovery_codes()
    user.mfa_recovery = [totp.hash_recovery(x) for x in codes]
    audit.record(session, username=user.username, source_ip=client_ip(request), action="auth.mfa_recovery_codes", target="user")
    session.commit()
    return {"recovery_codes": codes}


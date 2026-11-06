from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session, sessionmaker

from fwpro.agent.client import AgentClient
from fwpro.backup.versions import Actor
from fwpro.core.config import Settings
from fwpro.core.events import EventBus
from fwpro.database.models import User
from fwpro.monitoring.overview import LiveCache
from fwpro.realtime.hub import Hub
from fwpro.security.rbac import has_permission
from fwpro.security.tokens import ACCESS, ENROLL, decode_token


@dataclass
class AppContext:
    settings: Settings
    session_factory: sessionmaker[Session]
    agent: AgentClient
    bus: EventBus
    hub: Hub = field(default_factory=Hub)
    live: LiveCache = field(default_factory=LiveCache)
    box: Any = None  # fwpro.core.secretbox.SecretBox (channel credentials, MFA secrets)
    notifier: Any = None  # fwpro.notifications.service.Notifier
    report_scheduler: Any = None  # fwpro.reports.service.ReportScheduler
    peer_sync: Any = None  # fwpro.ha.sync.PeerSync
    next_retention: float = 0.0  # monotonic time of the next hourly retention purge
    history_transport: Any = None  # httpx transport for Prometheus/Loki (tests inject a mock)


def ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def get_session(c: AppContext = Depends(ctx)) -> Iterator[Session]:
    with c.session_factory() as session:
        yield session


def get_agent(c: AppContext = Depends(ctx)) -> AgentClient:
    return c.agent


def client_ip(request: Request) -> str | None:
    # Behind the reverse proxy, uvicorn's --proxy-headers sets request.client from X-Forwarded-For.
    return request.client.host if request.client else None


_bearer = HTTPBearer(auto_error=False)


def decode_claims(c: AppContext, token: str, typ: str = ACCESS) -> dict:
    """Validates signature (current or previous secret during a rotation), expiry and token type."""
    claims = decode_token(c.settings.jwt_secret.get_secret_value(), token, c.settings.jwt_secret_previous.get_secret_value())
    if claims.get("typ") != typ:
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def _user_from(creds: HTTPAuthorizationCredentials | None, session: Session, c: AppContext, typ: str) -> User:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
    if creds is None:
        raise unauthorized
    try:
        claims = decode_claims(c, creds.credentials, typ)
        user = session.get(User, int(claims["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError):
        raise unauthorized from None
    if user is None or not user.is_active or claims.get("tv") != user.token_version:
        raise unauthorized
    return user


def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
    c: AppContext = Depends(ctx),
) -> User:
    return _user_from(creds, session, c, ACCESS)


def enrolling_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
    c: AppContext = Depends(ctx),
) -> User:
    """A full session or one limited to MFA enrollment (MFA endpoints only)."""
    try:
        return _user_from(creds, session, c, ACCESS)
    except HTTPException:
        return _user_from(creds, session, c, ENROLL)


def require(permission: str):
    def dep(user: User = Depends(current_user)) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"missing permission {permission}")
        return user

    return dep


def actor(request: Request, user: User) -> Actor:
    return Actor(username=user.username, source_ip=client_ip(request))

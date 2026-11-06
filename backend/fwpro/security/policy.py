"""System security policy (spec §56) and data retention (spec §46), stored in `settings`."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from fwpro.database import settings as settings_repo
from fwpro.security.rbac import Role


class SecurityPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Roles that must use MFA. A user of such a role without MFA can log in only to enroll it.
    mfa_required_roles: list[Role] = Field(default_factory=list)
    # Retention, in days (0 = keep forever). Audit is kept forever unless set explicitly.
    event_retention_days: int = Field(default=180, ge=0, le=3650)
    notification_retention_days: int = Field(default=90, ge=0, le=3650)
    report_retention_days: int = Field(default=365, ge=0, le=3650)
    audit_retention_days: int = Field(default=0, ge=0, le=3650)


def load(session: Session) -> SecurityPolicy:
    return settings_repo.get_model(session, settings_repo.SECURITY_POLICY, SecurityPolicy) or SecurityPolicy()


def mfa_required(session: Session, role: str) -> bool:
    return role in {r.value for r in load(session).mfa_required_roles}

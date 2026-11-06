"""Configuration versioning (spec §44): every apply produces an immutable, diffable version."""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.audit import service as audit
from fwpro.backup.builder import build_desired_state, restore_config
from fwpro.database.models import ConfigVersion
from fwpro.state.models import DesiredState
from fwpro.state.validation import collect_errors


@dataclass
class Actor:
    username: str
    source_ip: str | None = None


class ApplyRejected(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def next_version(session: Session) -> int:
    return (session.scalar(select(func.max(ConfigVersion.version))) or 0) + 1


def get_version(session: Session, version: int) -> ConfigVersion | None:
    return session.scalar(select(ConfigVersion).where(ConfigVersion.version == version))


def apply_current(
    session: Session,
    agent: AgentClient,
    actor: Actor,
    *,
    comment: str = "",
    confirm_timeout_s: int | None = None,
) -> ConfigVersion:
    """Build the state from the database, version it, and hand it to the agent."""
    state = build_desired_state(session, version=next_version(session))
    return _deliver(session, agent, actor, state, comment=comment, confirm_timeout_s=confirm_timeout_s)


def _deliver(
    session: Session,
    agent: AgentClient,
    actor: Actor,
    state: DesiredState,
    *,
    comment: str,
    confirm_timeout_s: int | None,
    action: str = "config.apply",
) -> ConfigVersion:
    errors = collect_errors(state)
    if errors:
        audit.record(session, username=actor.username, source_ip=actor.source_ip, action=action,
                     target=f"version:{state.version}", result="failure", detail="; ".join(errors))
        session.commit()
        raise ApplyRejected(errors)

    row = ConfigVersion(
        version=state.version,
        sha256=state.content_hash(),
        state=state.model_dump(mode="json"),
        author=actor.username,
        comment=comment[:255],
        status="pending",
    )
    session.add(row)
    session.flush()

    try:
        result = agent.apply(state, confirm_timeout_s=confirm_timeout_s)
    except (AgentUnavailable, ValueError) as exc:
        result = {"ok": False, "error": str(exc)}

    row.result = result
    if result.get("ok"):
        row.status = "applied"
        row.applied_at = datetime.now(timezone.utc)
    else:
        row.status = "rolled_back" if result.get("rolled_back") else "failed"
    audit.record(
        session,
        username=actor.username,
        source_ip=actor.source_ip,
        action=action,
        target=f"version:{state.version}",
        after={"sha256": row.sha256, "comment": row.comment},
        result="success" if result.get("ok") else "failure",
        detail=result.get("error") or "",
    )
    session.commit()
    return row


def rollback_to(session: Session, agent: AgentClient, actor: Actor, version: int, *, confirm_timeout_s: int | None = None) -> ConfigVersion:
    """Restore the network configuration of `version` into the database and apply it as a new
    version. The current device inventory is kept (see restore_config)."""
    target = get_version(session, version)
    if target is None:
        raise LookupError(f"version {version} not found")
    old = DesiredState.model_validate(target.state)
    restore_config(session, old)
    state = build_desired_state(session, version=next_version(session))
    return _deliver(
        session, agent, actor, state,
        comment=f"rollback to v{version}", confirm_timeout_s=confirm_timeout_s, action="config.rollback",
    )


def diff_versions(a: ConfigVersion, b: ConfigVersion) -> str:
    def lines(v: ConfigVersion) -> list[str]:
        state = {k: val for k, val in v.state.items() if k not in ("version", "generated_at")}
        return json.dumps(state, indent=2, sort_keys=True).splitlines(keepends=True)

    return "".join(difflib.unified_diff(lines(a), lines(b), fromfile=f"v{a.version}", tofile=f"v{b.version}"))

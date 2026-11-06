"""Configuration sync to the HA peer (spec §57 "Configuración sincronizada").

The control plane runs on the primary. The configuration applied (and confirmed) on the local
agent is pushed to the peer agent over the sync link; a periodic check re-pushes it whenever the
peer is behind (it was off, rebooting or unreachable during an apply). The peer applies it with
its own node identity, so it is always ready to take over with the same rules.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.database.models import ConfigVersion
from fwpro.state.models import DesiredState

log = logging.getLogger(__name__)


class PeerSync:
    def __init__(self, session_factory: sessionmaker[Session], local: AgentClient, peer: AgentClient | None,
                 clock: Callable[[], float] = time.time) -> None:
        self.session_factory = session_factory
        self.local = local
        self.peer = peer
        self.clock = clock
        self.lock = threading.Lock()
        self.last: dict = {"state": "disabled" if peer is None else "pending"}

    def tick(self) -> dict:
        """Push the locally applied version if the peer does not have it. Never raises."""
        if self.peer is None:
            return self.last
        with self.lock:
            out: dict = {"checked_at": self.clock()}
            try:
                local_status = self.local.status()
            except AgentUnavailable as exc:
                out.update(state="local_unavailable", error=str(exc))
                self.last = out
                return out
            version = local_status.get("version")
            if local_status.get("pending_confirmation"):
                out.update(state="waiting_confirmation", local_version=version)  # never sync an unconfirmed config
                self.last = out
                return out
            try:
                peer_version = self.peer.status().get("version")
            except AgentUnavailable as exc:
                out.update(state="peer_unavailable", local_version=version, error=str(exc))
                self.last = out
                return out
            out.update(local_version=version, peer_version=peer_version)
            if version is None or version == peer_version:
                out["state"] = "in_sync" if version is not None else "nothing_applied"
                self.last = out
                return out
            with self.session_factory() as s:
                row = s.scalar(select(ConfigVersion).where(ConfigVersion.version == version))
            if row is None:
                out.update(state="error", error=f"version {version} not found in the database")
                self.last = out
                return out
            try:
                result = self.peer.apply(DesiredState.model_validate(row.state))
                ok = bool(result.get("ok"))
                out.update(state="in_sync" if ok else "peer_rejected", peer_version=version if ok else peer_version,
                           error=None if ok else result.get("error"), pushed=version)
            except (AgentUnavailable, ValueError) as exc:
                out.update(state="peer_unavailable", error=str(exc))
            if out["state"] != "in_sync":
                log.warning("HA config sync to peer failed: %s", out.get("error"))
            self.last = out
            return out

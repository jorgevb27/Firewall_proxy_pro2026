"""Sandbox job lifecycle in the agent (spec §27): STATIC ANALYSIS -> SANDBOX -> BEHAVIOR ANALYSIS.

Files reach the sandbox when static analysis/antivirus is not conclusive enough (SUSPICIOUS, or
executables if configured) or on demand from the Quarantine Center. While a file is being analysed
it stays blocked/quarantined (the gateway never delivers a file because a sandbox job is pending).
Verdict:
  score >= malicious_score or ransomware behaviour -> MALICIOUS: hash cached as malicious (future
    downloads blocked), quarantine record updated, event + automatic response for the device
  otherwise -> CLEAN: recorded; released automatically only if auto_release_clean is enabled
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from fwpro.agent.store import atomic_write
from fwpro.core.events import Severity
from fwpro.sandbox.cape import CapeClient, SandboxError
from fwpro.state.models import DesiredState

log = logging.getLogger(__name__)

FINAL = {"reported"}
FAILED = {"failed_analysis", "failed_processing", "failed_reporting"}


class SandboxManager:
    def __init__(self, state: Callable[[], DesiredState | None], token: Callable[[], str], path: Path,
                 emit: Callable[..., None], on_malicious: Callable[[dict], None], on_clean: Callable[[dict], None],
                 client_factory: Callable[[DesiredState, str], CapeClient] | None = None, clock=time.time,
                 load_file: Callable[[str], bytes | None] = lambda sha: None) -> None:
        self._load_file = load_file
        self._state, self._token, self.path, self._emit = state, token, path, emit
        self._on_malicious, self._on_clean = on_malicious, on_clean
        self._client_factory = client_factory or (lambda st, tok: CapeClient(st.sandbox.url, tok, st.sandbox.verify_tls))
        self.clock = clock
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self._pending_data: dict[str, bytes] = {}  # job id -> file (until uploaded; quarantine keeps a copy)
        try:
            for j in json.loads(path.read_text(encoding="utf-8")):
                self.jobs[j["id"]] = j
        except (OSError, ValueError, KeyError):
            pass

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(sorted(self.jobs.values(), key=lambda j: j["created"])[-2000:]))

    def should_submit(self, verdict: str, flags_executable: bool) -> bool:
        st = self._state()
        if st is None or not st.sandbox.enabled:
            return False
        sb = st.sandbox
        return (verdict == "SUSPICIOUS" and sb.submit_suspicious) or (flags_executable and sb.submit_executables)

    def enqueue(self, data: bytes, *, sha256: str, filename: str | None, client_ip: str | None, source: str,
                reason: str) -> dict | None:
        st = self._state()
        if st is None or not st.sandbox.enabled:
            return None
        if len(data) > st.sandbox.max_file_mb * 1024 * 1024:
            return None
        with self.lock:
            if any(j["sha256"] == sha256 and j["status"] in ("queued", "submitted", "running") for j in self.jobs.values()):
                return None  # already being analysed
            job = {"id": uuid.uuid4().hex[:12], "sha256": sha256, "filename": filename, "client_ip": client_ip,
                   "source": source, "reason": reason, "status": "queued", "task_id": None, "created": self.clock(),
                   "updated": self.clock(), "score": None, "verdict": None, "signatures": [], "behavior": {},
                   "network_hosts": [], "network_domains": [], "error": None}
            self.jobs[job["id"]] = job
            self._pending_data[job["id"]] = data
            self._save()
        return job

    def tick(self) -> None:
        st = self._state()
        if st is None or not st.sandbox.enabled:
            return
        try:
            client = self._client_factory(st, self._token())
        except Exception as exc:  # noqa: BLE001
            log.error("sandbox client: %s", exc)
            return
        for job in list(self.jobs.values()):
            try:
                self._advance(st, client, job)
            except SandboxError as exc:
                job["error"] = str(exc)[:300]
                job["updated"] = self.clock()
        with self.lock:
            self._save()

    def _advance(self, st: DesiredState, client: CapeClient, job: dict) -> None:
        timeout_s = st.sandbox.analysis_timeout_minutes * 60
        if job["status"] == "queued":
            data = self._pending_data.get(job["id"]) or self._load_file(job["sha256"])
            if data is None:
                job["status"], job["error"] = "failed", "file no longer available (agent restarted before upload)"
                return
            job["task_id"] = client.submit(data, job["filename"] or job["sha256"], timeout_s)
            job["status"], job["updated"], job["error"] = "submitted", self.clock(), None
            self._pending_data.pop(job["id"], None)
            return
        if job["status"] not in ("submitted", "running"):
            return
        status = client.status(job["task_id"])
        if status in FAILED:
            job["status"], job["error"] = "failed", f"sandbox status {status}"
            self._emit("sandbox.failed", f"Falló el análisis en sandbox de {job['filename']}", Severity.WARNING, **_meta(job))
            return
        if status not in FINAL:
            job["status"] = "running"
            if self.clock() - job["updated"] > timeout_s * 3:
                job["status"], job["error"] = "failed", "sandbox timeout"
            return
        rep = client.report(job["task_id"])
        job.update(score=rep.score, signatures=rep.signatures[:30], behavior=rep.behavior, network_hosts=rep.network_hosts,
                   network_domains=rep.network_domains, updated=self.clock(), status="done")
        malicious = rep.score >= st.sandbox.malicious_score or rep.ransomware
        job["verdict"] = "MALICIOUS" if malicious else "CLEAN"
        job["ransomware"] = rep.ransomware
        if malicious:
            self._on_malicious(job)
        else:
            self._on_clean(job)

    def view(self, limit: int = 200) -> list[dict]:
        with self.lock:
            return sorted(self.jobs.values(), key=lambda j: j["created"], reverse=True)[:limit]


def _meta(job: dict) -> dict:
    return {"sha256": job["sha256"], "filename": job["filename"], "ip": job["client_ip"], "task_id": job["task_id"]}

"""Client for an external CAPEv2 sandbox (REST API "apiv2"), spec §27.

The sandbox must run on a separate, isolated host (its own VLAN, no route to production); the
gateway only uploads files and reads reports. Endpoints used (CAPEv2 apiv2, token authentication):

  POST /apiv2/tasks/create/file/          multipart "file" (+ timeout)   -> data.task_ids
  GET  /apiv2/tasks/view/<id>/                                            -> data.status
  GET  /apiv2/tasks/get/report/<id>/json/                                 -> report (malscore, signatures,
                                                                             behavior, network)
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

RANSOMWARE_SIGNATURE_HINTS = ("ransom", "shadow", "vssadmin", "crypt", "encrypt", "bcdedit", "wbadmin")


class SandboxError(RuntimeError):
    pass


@dataclass
class SandboxReport:
    score: float
    signatures: list[dict] = field(default_factory=list)  # {name, description, severity}
    behavior: dict = field(default_factory=dict)  # processes, files_created, registry_keys, mutexes ...
    network_hosts: list[str] = field(default_factory=list)
    network_domains: list[str] = field(default_factory=list)
    ransomware: bool = False


def parse_report(rep: dict) -> SandboxReport:
    sigs = [{"name": s.get("name", ""), "description": s.get("description", "")[:300], "severity": s.get("severity", 1)}
            for s in rep.get("signatures", []) or []]
    beh = rep.get("behavior", {}) or {}
    summary = beh.get("summary", {}) or {}
    processes = [p.get("process_name") for p in beh.get("processes", []) or [] if p.get("process_name")]
    net = rep.get("network", {}) or {}
    hosts = [h if isinstance(h, str) else h.get("ip", "") for h in net.get("hosts", []) or []]
    domains = [d.get("domain", "") if isinstance(d, dict) else str(d) for d in net.get("domains", []) or []]
    text = " ".join(f"{s['name']} {s['description']}" for s in sigs).lower()
    return SandboxReport(
        score=float(rep.get("malscore", rep.get("info", {}).get("score", 0)) or 0),
        signatures=sigs,
        behavior={
            "processes": processes[:50],
            "files_written": (summary.get("write_files") or summary.get("files") or [])[:50],
            "registry_written": (summary.get("write_keys") or summary.get("keys") or [])[:50],
            "commands": (summary.get("executed_commands") or [])[:20],
            "mutexes": (summary.get("mutexes") or [])[:20],
        },
        network_hosts=[h for h in hosts if h][:50],
        network_domains=[d for d in domains if d][:50],
        ransomware=any(h in text for h in RANSOMWARE_SIGNATURE_HINTS),
    )


class CapeClient:
    def __init__(self, url: str, token: str, verify_tls: bool = True, timeout: float = 60.0, transport=None) -> None:
        headers = {"Authorization": f"Token {token}"} if token else {}
        self._http = httpx.Client(base_url=url.rstrip("/"), headers=headers, verify=verify_tls, timeout=timeout, transport=transport)

    def _json(self, resp: httpx.Response) -> dict:
        if resp.status_code >= 400:
            raise SandboxError(f"sandbox HTTP {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
        if isinstance(data, dict) and data.get("error"):
            raise SandboxError(f"sandbox error: {data.get('error_value') or data.get('message') or data}")
        return data

    def submit(self, data: bytes, filename: str, timeout_s: int) -> int:
        try:
            resp = self._http.post("/apiv2/tasks/create/file/", files={"file": (filename or "sample.bin", data)},
                                   data={"timeout": str(timeout_s)})
        except httpx.HTTPError as exc:
            raise SandboxError(f"sandbox unreachable: {exc}") from exc
        ids = (self._json(resp).get("data") or {}).get("task_ids") or []
        if not ids:
            raise SandboxError("sandbox did not return a task id")
        return int(ids[0])

    def status(self, task_id: int) -> str:
        try:
            return str((self._json(self._http.get(f"/apiv2/tasks/view/{task_id}/")).get("data") or {}).get("status", "unknown"))
        except httpx.HTTPError as exc:
            raise SandboxError(f"sandbox unreachable: {exc}") from exc

    def report(self, task_id: int) -> SandboxReport:
        try:
            return parse_report(self._json(self._http.get(f"/apiv2/tasks/get/report/{task_id}/json/")))
        except httpx.HTTPError as exc:
            raise SandboxError(f"sandbox unreachable: {exc}") from exc

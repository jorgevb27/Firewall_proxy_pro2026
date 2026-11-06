"""Secure File Gateway orchestration in the agent: scanning web downloads (ICAP) and files extracted
by Suricata from LAN traffic, quarantine, events and automatic response (spec §21-§26, §62)."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path

from fwpro.antivirus.engine import ScanResult, Scanner, Verdict, malware_severity
from fwpro.core.events import Severity
from fwpro.ids.suricata import FILESTORE_DIR
from fwpro.quarantine.store import QuarantineStore
from fwpro.secure_file_gateway.icap import IcapRequest, block_page
from fwpro.state.models import DesiredState

log = logging.getLogger(__name__)

# Responses that are pages, not files: scanned, but only recorded when something is found.
PAGE_TYPES = ("text/html", "text/css", "application/json", "text/plain", "application/xml", "text/xml")


class FileGateway:
    def __init__(self, scanner: Scanner, quarantine: QuarantineStore, state: Callable[[], DesiredState | None],
                 emit: Callable[..., None], respond: Callable[..., list[str]], scans_log: Path,
                 filestore: Path = Path(FILESTORE_DIR), clock: Callable[[], float] = time.time) -> None:
        self.scanner, self.quarantine, self._state, self._emit, self._respond = scanner, quarantine, state, emit, respond
        self.scans_log, self.filestore, self.clock = scans_log, filestore, clock
        self.recent: deque[dict] = deque(maxlen=5000)
        self.lock = threading.Lock()
        self.counters = {"scanned": 0, "blocked": 0, "malicious": 0, "suspicious": 0, "not_inspectable": 0}
        self.sandbox = None  # fwpro.sandbox.manager.SandboxManager, set by the agent

    # ------------------------------------------------------------------ common handling
    def handle(self, data: bytes, *, filename: str | None, source: str, client_ip: str | None, url: str | None = None,
               remote_ip: str | None = None, content_type: str | None = None, truncated: bool = False,
               record_clean: bool = True) -> ScanResult:
        if truncated:
            # Bigger than max_scan_mb: no engine saw the whole file.
            result = self.scanner._result(data, "-" * 64, filename, "unknown", Verdict.NOT_INSPECTABLE, "allow", None, [],
                                          ["archivo mayor que el límite de análisis"])
        else:
            result = self.scanner.scan(data, filename)
        entry = {**result.to_dict(), "source": source, "client_ip": client_ip, "url": url, "remote_ip": remote_ip,
                 "content_type": content_type, "evidence": "NOT_INSPECTABLE" if result.verdict == Verdict.NOT_INSPECTABLE else "OBSERVED"}
        with self.lock:
            self.counters["scanned"] += 1
            if result.action == "block":
                self.counters["blocked"] += 1
            key = result.verdict.value.lower()
            if key in self.counters:
                self.counters[key] += 1
        interesting = result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.NOT_INSPECTABLE) or result.action == "block"
        if interesting or record_clean:
            self.recent.append(entry)
            self._log(entry)
        if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS) or result.action == "block":
            self._on_detection(data, result, entry)
        if self.sandbox is not None and not result.cached and result.verdict != Verdict.MALICIOUS \
                and self.sandbox.should_submit(result.verdict.value, result.true_type in ("pe", "elf")):
            self.sandbox.enqueue(data, sha256=result.sha256, filename=result.filename, client_ip=client_ip,
                                 source=source, reason="; ".join(result.reasons[:3]) or result.verdict.value)
        return result

    def _log(self, entry: dict) -> None:
        try:
            self.scans_log.parent.mkdir(parents=True, exist_ok=True)
            with self.scans_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, default=str) + "\n")
        except OSError:
            log.exception("cannot write scan log")

    def _on_detection(self, data: bytes, result: ScanResult, entry: dict) -> None:
        state = self._state()
        severity = malware_severity(result)
        quarantined = False
        if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS) or result.action == "block":
            self.quarantine.put(data, {
                "sha256": result.sha256, "sha1": result.sha1, "md5": result.md5, "filename": result.filename,
                "true_type": result.true_type, "size": result.size, "verdict": result.verdict.value,
                "signature": result.signature, "reasons": result.reasons, "engines": result.engines,
                "source": entry["source"], "client_ip": entry["client_ip"], "url": entry["url"], "action": result.action,
            })
            quarantined = True
        actions: list[str] = []
        if state is not None and result.verdict == Verdict.MALICIOUS:
            actions = self._respond(state, severity, entry["client_ip"], entry.get("remote_ip"),
                                    f"malware {result.signature} en {result.filename}",
                                    event_type="file.malware", sha256=result.sha256)
        verb = "BLOQUEADO" if result.action == "block" else "detectado (no bloqueado: tráfico no interceptable en línea)" \
            if entry["source"] == "lan" else "permitido por política"
        kind = "file.malware" if result.verdict == Verdict.MALICIOUS else "file.suspicious" if result.verdict == Verdict.SUSPICIOUS else "file.blocked"
        what = result.signature or "; ".join(result.reasons[:2]) or result.verdict.value
        self._emit(kind, f"{'MALWARE' if result.verdict == Verdict.MALICIOUS else 'Archivo sospechoso'}: {result.filename or '(sin nombre)'} — {what} — {verb}",
                   Severity(severity if severity != "info" else "warning"), ip=entry["client_ip"], sha256=result.sha256,
                   filename=result.filename, signature=result.signature, verdict=result.verdict.value, action=result.action,
                   source=entry["source"], url=entry["url"], quarantined=quarantined, response=actions)

    # ------------------------------------------------------------------ ICAP (web downloads)
    def icap_decide(self, req: IcapRequest) -> tuple[str, bytes | None]:
        state = self._state()
        if state is None or not state.antivirus.enabled or req.body is None:
            return "allow", None
        ctype = req.content_type
        is_page = ctype.startswith(PAGE_TYPES)
        result = self.handle(req.body, filename=req.filename, source="web", client_ip=req.client_ip, url=req.url,
                             content_type=ctype, truncated=req.truncated, record_clean=not is_page)
        if result.action == "block":
            return "block", block_page(result.filename, result.reasons or [result.signature or result.verdict.value], result.sha256)
        return "allow", None

    def max_body(self) -> int:
        state = self._state()
        return (state.antivirus.max_scan_mb if state else 50) * 1024 * 1024

    # ------------------------------------------------------------------ files extracted by Suricata
    def on_fileinfo(self, rec: dict, home_net_contains: Callable[[str], bool]) -> ScanResult | None:
        state = self._state()
        fi = rec.get("fileinfo") or {}
        if state is None or not state.antivirus.enabled or not state.antivirus.scan_lan_files or not fi.get("stored"):
            return None
        sha = fi.get("sha256")
        if not sha:
            return None
        path = self.filestore / sha[:2] / sha
        try:
            data = path.read_bytes()
        except OSError:
            return None
        src, dst = rec.get("src_ip"), rec.get("dest_ip")
        client = src if src and home_net_contains(src) else dst if dst and home_net_contains(dst) else None
        remote = dst if client == src else src
        try:
            return self.handle(data, filename=fi.get("filename"), source="lan", client_ip=client,
                               remote_ip=None if remote and home_net_contains(remote) else remote,
                               url=f"{rec.get('app_proto', '?')}://{dst}/{fi.get('filename', '')}")
        finally:
            try:
                os.unlink(path)  # the extracted copy is not kept; detections are in quarantine
            except OSError:
                pass

    def view(self, limit: int = 200) -> dict:
        with self.lock:
            counters = dict(self.counters)
        return {"counters": counters, "recent": list(self.recent)[-limit:][::-1]}

"""File analysis (spec §22-§25, §37, §61): pluggable antivirus engines + static analysis + policy.

* `AntivirusEngine` is the abstraction (spec §22). `ClamAVEngine` speaks clamd's INSTREAM protocol
  over its socket; other engines (commercial, external API) implement the same two methods.
* `StaticAnalyzer` never trusts the file name (spec §24): it detects the real type from magic bytes
  and flags double extensions, type/extension mismatches, Office macros, active PDF content and
  encrypted archives (which no engine can inspect: NOT_INSPECTABLE, spec §35/§65).
* `Scanner` hashes (SHA-256 primary; SHA-1/MD5 only as auxiliary identifiers, spec §25), reuses
  recent verdicts by hash, combines engines and applies the configured policy.
"""

from __future__ import annotations

import hashlib
import io
import re
import socket
import struct
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Protocol

from fwpro.state.models import AntivirusSettings


class Verdict(StrEnum):
    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"
    NOT_INSPECTABLE = "NOT_INSPECTABLE"
    ERROR = "ERROR"


@dataclass
class EngineResult:
    engine: str
    verdict: Verdict
    signature: str | None = None
    detail: str | None = None


class AntivirusEngine(Protocol):
    name: str

    def scan_bytes(self, data: bytes) -> EngineResult: ...

    def info(self) -> dict: ...


# ---------------------------------------------------------------------------- ClamAV


class ClamAVEngine:
    """clamd client (unix socket or tcp://host:port). Uses null-terminated 'z' commands."""

    name = "clamav"

    def __init__(self, address: str = "/run/clamav/clamd.ctl", timeout: float = 60.0, chunk: int = 64 * 1024) -> None:
        self.address, self.timeout, self.chunk = address, timeout, chunk

    def _connect(self) -> socket.socket:
        if self.address.startswith("tcp://"):
            host, _, port = self.address[6:].rpartition(":")
            s = socket.create_connection((host, int(port)), timeout=self.timeout)
        else:
            if not hasattr(socket, "AF_UNIX"):  # e.g. a Windows development machine
                raise OSError("unix sockets are not available on this platform; use tcp://host:port")
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(self.address)
        return s

    def _command(self, cmd: bytes) -> str:
        with self._connect() as s:
            s.sendall(b"z" + cmd + b"\0")
            return _read_reply(s)

    def ping(self) -> bool:
        try:
            return self._command(b"PING") == "PONG"
        except OSError:
            return False

    def info(self) -> dict:
        """'ClamAV 1.0.7/27442/Thu Oct 30 08:21:42 2026' -> engine, database version and date."""
        try:
            raw = self._command(b"VERSION")
        except OSError as exc:
            return {"engine": "clamav", "available": False, "error": str(exc)}
        if "UNAVAILABLE" in raw:  # ClamAV >= 1.5 hides it unless clamd.conf says EnableVersionCommand yes
            return {"engine": "clamav", "available": True, "version": "ClamAV", "db_version": None, "db_date": None}
        parts = raw.split("/")
        return {"engine": "clamav", "available": True, "version": parts[0],
                "db_version": parts[1] if len(parts) > 1 else None, "db_date": parts[2] if len(parts) > 2 else None}

    def scan_bytes(self, data: bytes) -> EngineResult:
        try:
            with self._connect() as s:
                s.sendall(b"zINSTREAM\0")
                view = memoryview(data)
                for i in range(0, len(view), self.chunk):
                    part = view[i : i + self.chunk]
                    s.sendall(struct.pack("!I", len(part)) + part)
                s.sendall(struct.pack("!I", 0))
                reply = _read_reply(s)
        except OSError as exc:
            return EngineResult(self.name, Verdict.ERROR, detail=f"clamd unreachable: {exc}")
        # "stream: OK" | "stream: <Signature> FOUND" | "INSTREAM size limit exceeded. ERROR"
        if reply.endswith("FOUND"):
            return EngineResult(self.name, Verdict.MALICIOUS, signature=reply.split(":", 1)[1].strip()[: -len("FOUND")].strip())
        if reply.endswith("OK"):
            return EngineResult(self.name, Verdict.CLEAN)
        if "size limit" in reply.lower():
            return EngineResult(self.name, Verdict.NOT_INSPECTABLE, detail="larger than clamd StreamMaxLength")
        return EngineResult(self.name, Verdict.ERROR, detail=reply[:200])


def _read_reply(s: socket.socket) -> str:
    buf = b""
    while not buf.endswith(b"\0"):
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf.rstrip(b"\0").decode("utf-8", "replace").strip()


# ---------------------------------------------------------------------------- static analysis

EXECUTABLE_EXT = {"exe", "dll", "scr", "com", "pif", "msi", "msp", "cpl", "sys", "elf", "bin", "apk", "jar"}
SCRIPT_EXT = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "bat", "cmd", "ps1", "psm1", "hta", "lnk", "sh", "py", "reg", "iso", "img"}
DOC_EXT = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "odt", "txt", "jpg", "png", "zip", "rar", "7z"}


def true_type(data: bytes) -> str:
    """Real content type from magic bytes (spec §24: never trust the extension)."""
    h = data[:8]
    if h.startswith(b"MZ"):
        return "pe"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h.startswith(b"%PDF"):
        return "pdf"
    if h.startswith(b"PK\x03\x04") or h.startswith(b"PK\x05\x06"):
        return "zip"
    if h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"  # legacy Office / MSI
    if h.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if h.startswith(b"{\\rtf"):
        return "rtf"
    if h.startswith(b"\x1f\x8b"):
        return "gzip"
    if h.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8")):
        return "image"
    if h.startswith(b"#!"):
        return "script"
    sample = data[:4096]
    if sample and all(b in b"\t\n\r" or 32 <= b < 127 or b >= 128 for b in sample):
        return "text"
    return "binary"


def _ext(name: str) -> list[str]:
    return [p.lower() for p in name.rsplit("/", 1)[-1].split(".")[1:]]


@dataclass
class StaticFindings:
    true_type: str
    reasons: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)  # executable, script, macro, double_extension, mismatch, encrypted_archive, active_pdf


class StaticAnalyzer:
    name = "static"

    def analyze(self, data: bytes, filename: str | None) -> StaticFindings:
        t = true_type(data)
        f = StaticFindings(t)
        exts = _ext(filename or "")
        last = exts[-1] if exts else ""
        if t in ("pe", "elf") or last in EXECUTABLE_EXT:
            f.flags.add("executable")
        if last in SCRIPT_EXT or t == "script":
            f.flags.add("script")
        if len(exts) >= 2 and exts[-2] in DOC_EXT and (last in EXECUTABLE_EXT or last in SCRIPT_EXT):
            f.flags.add("double_extension")
            f.reasons.append(f"doble extensión: .{exts[-2]}.{last}")
        if t in ("pe", "elf") and last and last not in EXECUTABLE_EXT:
            f.flags.add("mismatch")
            f.reasons.append(f"ejecutable disfrazado de .{last}")
        if t == "ole" and (b"_VBA_PROJECT" in data or b"VBA" in data[:2_000_000] and b"Attribute VB_" in data):
            f.flags.add("macro")
            f.reasons.append("documento Office con macros VBA")
        if t == "zip":
            self._zip(data, f)
        if t == "pdf":
            active = [k for k in (b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch", b"/EmbeddedFile") if k in data]
            if any(k in active for k in (b"/JavaScript", b"/Launch", b"/JS")):
                f.flags.add("active_pdf")
                f.reasons.append("PDF con contenido activo: " + ", ".join(k.decode() for k in active))
        if "executable" in f.flags:
            f.reasons.append("ejecutable")
        if "script" in f.flags:
            f.reasons.append("script")
        return f

    def _zip(self, data: bytes, f: StaticFindings) -> None:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()
        except (zipfile.BadZipFile, ValueError, OSError):
            f.reasons.append("ZIP dañado")
            return
        names = [i.filename for i in infos]
        if any(i.flag_bits & 0x1 for i in infos):
            f.flags.add("encrypted_archive")
            f.reasons.append("archivo comprimido cifrado: contenido no inspeccionable")
        if any(n.endswith("vbaProject.bin") for n in names):
            f.flags.add("macro")
            f.reasons.append("documento Office con macros (vbaProject.bin)")
        for n in names:
            sub = _ext(n)
            if sub and (sub[-1] in EXECUTABLE_EXT or sub[-1] in SCRIPT_EXT):
                f.flags.add("archive_executable")
                f.reasons.append(f"el comprimido contiene {n.rsplit('/', 1)[-1]}")
                if len(sub) >= 2 and sub[-2] in DOC_EXT:
                    f.flags.add("double_extension")
                break


# ---------------------------------------------------------------------------- scanner + policy


@dataclass
class ScanResult:
    sha256: str
    sha1: str
    md5: str
    size: int
    filename: str | None
    true_type: str
    verdict: Verdict
    action: str  # allow | block
    signature: str | None
    engines: list[dict]
    reasons: list[str]
    cached: bool = False
    scanned_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d


_RANSOM_RE = re.compile(r"ransom|crypt|locker|wannacry|ryuk|lockbit|conti", re.I)


def malware_severity(result: ScanResult) -> str:
    if result.verdict == Verdict.MALICIOUS:
        return "critical" if result.signature and _RANSOM_RE.search(result.signature) else "high"
    if result.verdict == Verdict.SUSPICIOUS:
        return "warning"
    return "info"


class Scanner:
    def __init__(self, engines, settings_fn, allowlist_fn=lambda: set(), clock=time.time, ioc_fn=None) -> None:
        # ioc_fn() -> ({hash: (action, label)}, {lowercase filename: (action, label)}), spec §63
        self._iocs = ioc_fn or (lambda: ({}, {}))
        # a list of engines, or a callable returning it (the clamd address can change with the config)
        self.engines = engines
        self.static = StaticAnalyzer()
        self._settings = settings_fn
        self._allowlist = allowlist_fn
        self.clock = clock
        self._cache: dict[str, ScanResult] = {}
        self._lock = threading.Lock()

    def scan(self, data: bytes, filename: str | None = None) -> ScanResult:
        settings: AntivirusSettings = self._settings()
        sha256 = hashlib.sha256(data).hexdigest()
        now = self.clock()
        if sha256 in self._allowlist():
            return self._result(data, sha256, filename, true_type(data), Verdict.CLEAN, "allow", None, [],
                                ["hash liberado por un administrador"])
        ioc = self._ioc_verdict(data, sha256, filename)
        if ioc is not None:
            return ioc
        with self._lock:
            hit = self._cache.get(sha256)
        if hit and now - hit.scanned_at < settings.reuse_verdict_hours * 3600:
            # Spec §25: reuse a previous verdict for the same hash (the name may differ).
            reused = ScanResult(**{**hit.__dict__, "filename": filename, "cached": True})
            return reused

        findings = self.static.analyze(data, filename)
        engine_results: list[EngineResult] = []
        if len(data) > settings.max_scan_mb * 1024 * 1024:
            engine_results.append(EngineResult("policy", Verdict.NOT_INSPECTABLE, detail=f"mayor que {settings.max_scan_mb} MB"))
        else:
            engines = self.engines() if callable(self.engines) else self.engines
            engine_results = [e.scan_bytes(data) for e in engines]

        verdict, signature, reasons = self._combine(findings, engine_results, settings)
        action = self._decide(verdict, findings, settings, engine_results)
        result = self._result(data, sha256, filename, findings.true_type, verdict, action, signature,
                              [asdict(r) | {"verdict": r.verdict.value} for r in engine_results], reasons)
        if verdict not in (Verdict.ERROR,):
            with self._lock:
                self._cache[sha256] = result
                if len(self._cache) > 50_000:
                    self._cache.pop(next(iter(self._cache)))
        return result

    def _ioc_verdict(self, data: bytes, sha256: str, filename: str | None) -> ScanResult | None:
        hashes, names = self._iocs()
        if not hashes and not names:
            return None
        hit = hashes.get(sha256) or hashes.get(hashlib.sha1(data).hexdigest()) or hashes.get(hashlib.md5(data).hexdigest())
        kind = "hash"
        if hit is None and filename:
            hit = names.get(filename.rsplit("/", 1)[-1].lower())
            kind = "nombre de archivo"
        if hit is None:
            return None
        action, label = hit
        reasons = [f"IOC ({kind}): {label}"]
        if action == "block" and kind == "hash":
            return self._result(data, sha256, filename, true_type(data), Verdict.MALICIOUS, "block", f"IOC:{label}", [], reasons)
        if action == "block":
            return self._result(data, sha256, filename, true_type(data), Verdict.SUSPICIOUS, "block", None, [], reasons)
        if action == "alert":
            return self._result(data, sha256, filename, true_type(data), Verdict.SUSPICIOUS, "allow", None, [], reasons)
        return None  # monitor: normal scan; the match is reported by the caller's event log only

    def _result(self, data, sha256, filename, ttype, verdict, action, signature, engines, reasons) -> ScanResult:
        return ScanResult(sha256=sha256, sha1=hashlib.sha1(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
                          size=len(data), filename=filename, true_type=ttype, verdict=verdict, action=action,
                          signature=signature, engines=engines, reasons=reasons, scanned_at=self.clock())

    def _combine(self, f: StaticFindings, results: list[EngineResult], s: AntivirusSettings) -> tuple[Verdict, str | None, list[str]]:
        reasons = list(f.reasons)
        mal = next((r for r in results if r.verdict == Verdict.MALICIOUS), None)
        if mal:
            return Verdict.MALICIOUS, mal.signature, reasons + [f"{mal.engine}: {mal.signature}"]
        suspicious_flags = {"double_extension", "mismatch"} | ({"macro"} if s.block_macros else set()) | {"active_pdf"}
        if f.flags & suspicious_flags:
            return Verdict.SUSPICIOUS, None, reasons
        if "encrypted_archive" in f.flags or any(r.verdict == Verdict.NOT_INSPECTABLE for r in results):
            return Verdict.NOT_INSPECTABLE, None, reasons + [r.detail for r in results if r.detail]
        if results and all(r.verdict == Verdict.ERROR for r in results):
            return Verdict.ERROR, None, reasons + [r.detail or "error" for r in results]
        if not results:
            return Verdict.UNKNOWN, None, reasons
        return Verdict.CLEAN, None, reasons

    def _decide(self, v: Verdict, f: StaticFindings, s: AntivirusSettings, results: list[EngineResult]) -> str:
        if v == Verdict.MALICIOUS:
            return "block"
        if v == Verdict.SUSPICIOUS:
            if ("double_extension" in f.flags and s.block_double_extension) or "mismatch" in f.flags \
                    or ("macro" in f.flags and s.block_macros) or ("active_pdf" in f.flags and s.block_active_pdf):
                return "block"
            # suspicious but not blocked by policy: delivered, and reported as SUSPICIOUS
        if "executable" in f.flags and s.block_executables:
            return "block"
        if ("script" in f.flags or "archive_executable" in f.flags) and s.block_scripts:
            return "block"
        if v == Verdict.NOT_INSPECTABLE:
            return "block" if ("encrypted_archive" in f.flags and s.block_encrypted_archives) else "allow"
        if v == Verdict.ERROR:
            return "allow" if s.fail_open else "block"
        return "allow"

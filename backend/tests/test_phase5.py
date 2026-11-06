import io
import socket
import socketserver
import struct
import threading
import zipfile

import pytest

from fwpro.antivirus.engine import ClamAVEngine, EngineResult, Scanner, StaticAnalyzer, Verdict, malware_severity, true_type
from fwpro.quarantine.store import QuarantineStore
from fwpro.ransomware.smb import SmbMonitor
from fwpro.secure_file_gateway.gateway import FileGateway
from fwpro.secure_file_gateway.icap import IcapServer, serve_in_thread
from fwpro.state.models import AntivirusSettings, RansomwareSettings
from tests.factories import sample_state

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# Harmless marker for tests that write files to disk: the developer's own antivirus (e.g. Windows
# Defender) blocks reading a real EICAR file, which is the antivirus doing its job, not a bug.
MARKER = b"FWPRO-HARMLESS-TEST-MALWARE-MARKER"
PE = b"MZ\x90\x00" + b"\x00" * 200


class FakeEngine:
    name = "fake"

    def __init__(self):
        self.calls = 0

    def scan_bytes(self, data):
        self.calls += 1
        if b"EICAR" in data or MARKER in data:
            return EngineResult("fake", Verdict.MALICIOUS, signature="Eicar-Test-Signature")
        return EngineResult("fake", Verdict.CLEAN)

    def info(self):
        return {"engine": "fake", "available": True}


def scanner(settings=None, engine=None, allow=()):
    s = settings or AntivirusSettings(enabled=True)
    return Scanner([engine or FakeEngine()], lambda: s, lambda: set(allow))


def make_zip(files: dict, encrypted: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    raw = bytearray(buf.getvalue())
    if encrypted:  # set the "encrypted" general-purpose flag on every entry header
        for sig in (b"PK\x03\x04", b"PK\x01\x02"):
            i = raw.find(sig)
            while i != -1:
                off = i + (6 if sig == b"PK\x03\x04" else 8)
                raw[off] |= 0x01
                i = raw.find(sig, i + 4)
    return bytes(raw)


# ---------------------------------------------------------------------------- static analysis


def test_true_type_ignores_extension():
    assert true_type(PE) == "pe" and true_type(b"%PDF-1.7") == "pdf" and true_type(make_zip({"a": "b"})) == "zip"


def test_double_extension_and_disguised_executable():
    f = StaticAnalyzer().analyze(PE, "factura.pdf.exe")
    assert {"double_extension", "executable"} <= f.flags
    f = StaticAnalyzer().analyze(PE, "factura.pdf")  # PE content named .pdf
    assert "mismatch" in f.flags


def test_macro_and_archive_findings():
    docm = make_zip({"[Content_Types].xml": "x", "word/vbaProject.bin": "vba"})
    assert "macro" in StaticAnalyzer().analyze(docm, "pedido.docm").flags
    z = make_zip({"docs/factura.pdf.exe": "MZ"})
    f = StaticAnalyzer().analyze(z, "factura.zip")
    assert {"archive_executable", "double_extension"} <= f.flags
    assert "encrypted_archive" in StaticAnalyzer().analyze(make_zip({"a.txt": "x"}, encrypted=True), "x.zip").flags


def test_active_pdf():
    f = StaticAnalyzer().analyze(b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) >>", "doc.pdf")
    assert "active_pdf" in f.flags


# ---------------------------------------------------------------------------- scanner & policy


def test_malicious_blocked_with_hashes():
    r = scanner().scan(EICAR, "eicar.com")
    assert r.verdict == Verdict.MALICIOUS and r.action == "block" and r.signature == "Eicar-Test-Signature"
    assert len(r.sha256) == 64 and len(r.md5) == 32 and malware_severity(r) == "high"


def test_policy_decisions():
    assert scanner().scan(PE, "factura.pdf.exe").action == "block"  # double extension
    assert scanner().scan(PE, "setup.exe").action == "allow"  # executables allowed by default (scanned)
    assert scanner(AntivirusSettings(enabled=True, block_executables=True)).scan(PE, "setup.exe").action == "block"
    enc = make_zip({"a.txt": "x"}, encrypted=True)
    r = scanner().scan(enc, "x.zip")
    assert r.verdict == Verdict.NOT_INSPECTABLE and r.action == "allow"
    assert scanner(AntivirusSettings(enabled=True, block_encrypted_archives=True)).scan(enc, "x.zip").action == "block"


def test_verdict_reused_by_hash():
    eng = FakeEngine()
    s = scanner(engine=eng)
    s.scan(b"hello world", "a.txt")
    r = s.scan(b"hello world", "renamed.txt")
    assert eng.calls == 1 and r.cached and r.filename == "renamed.txt"


def test_released_hash_allowed():
    import hashlib

    r = scanner(allow={hashlib.sha256(EICAR).hexdigest()}).scan(EICAR, "eicar.com")
    assert r.action == "allow" and r.verdict == Verdict.CLEAN


def test_engine_error_follows_fail_mode():
    class Broken(FakeEngine):
        def scan_bytes(self, data):
            return EngineResult("fake", Verdict.ERROR, detail="down")

    assert scanner(engine=Broken()).scan(b"data", "a.txt").action == "allow"
    assert scanner(AntivirusSettings(enabled=True, fail_open=False), engine=Broken()).scan(b"data2", "a.txt").action == "block"


# ---------------------------------------------------------------------------- clamd protocol


class FakeClamd(socketserver.BaseRequestHandler):
    def handle(self):
        cmd = b""
        while not cmd.endswith(b"\0"):
            cmd += self.request.recv(1)
        if cmd == b"zPING\0":
            self.request.sendall(b"PONG\0")
        elif cmd == b"zVERSION\0":
            self.request.sendall(b"ClamAV 1.0.7/27442/Thu Oct 30 08:21:42 2026\0")
        elif cmd == b"zINSTREAM\0":
            data = b""
            while True:
                n = struct.unpack("!I", self._recv(4))[0]
                if n == 0:
                    break
                data += self._recv(n)
            self.request.sendall(b"stream: Eicar-Test-Signature FOUND\0" if b"EICAR" in data else b"stream: OK\0")

    def _recv(self, n):
        buf = b""
        while len(buf) < n:
            buf += self.request.recv(n - len(buf))
        return buf


@pytest.fixture
def clamd():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeClamd)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"tcp://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_clamav_engine_protocol(clamd):
    eng = ClamAVEngine(clamd, chunk=7)  # tiny chunks exercise the INSTREAM framing
    assert eng.ping()
    assert eng.info()["db_version"] == "27442"
    assert eng.scan_bytes(EICAR).signature == "Eicar-Test-Signature"
    assert eng.scan_bytes(b"clean").verdict == Verdict.CLEAN
    assert ClamAVEngine("tcp://127.0.0.1:1", timeout=1).scan_bytes(b"x").verdict == Verdict.ERROR


# ---------------------------------------------------------------------------- quarantine


def test_quarantine_store(tmp_path):
    q = QuarantineStore(tmp_path)
    rec = q.put(MARKER * 4, {"sha256": "a" * 64, "filename": "eicar.com"})
    assert rec["occurrences"] == 1 and q.put(MARKER * 4, {"sha256": "a" * 64})["occurrences"] == 2
    stored = (tmp_path / "files" / ("a" * 64 + ".gz")).read_bytes()
    assert MARKER not in stored  # compressed, never the raw bytes on disk
    assert q.release("a" * 64) and "a" * 64 in q.allowlist() and q.get("a" * 64)["status"] == "released"
    assert q.delete("a" * 64) and q.list() == []


# ---------------------------------------------------------------------------- gateway + ICAP


def make_gateway(tmp_path, settings=None):
    events, responses = [], []
    av = settings or {"enabled": True}
    state = sample_state(antivirus=av, security={"response": [{"min_severity": "high", "actions": ["isolate_device"]}]})
    gw = FileGateway(Scanner([FakeEngine()], lambda: state.antivirus, lambda: set()), QuarantineStore(tmp_path / "q"),
                     lambda: state, lambda t, text, sev, **m: events.append((t, sev.value, m)),
                     lambda st, sev, ip, remote, reason, **kw: responses.append((sev, ip)) or ["isolated"],
                     tmp_path / "scans.jsonl", filestore=tmp_path / "filestore")
    return gw, events, responses


def icap_respmod(port, body: bytes, url="http://dl.example/eicar.com", ctype="application/octet-stream"):
    req_hdr = f"GET {url} HTTP/1.1\r\nHost: dl.example\r\n\r\n".encode()
    res_hdr = f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    head = (f"RESPMOD icap://127.0.0.1:{port}/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n"
            f"X-Client-IP: 192.168.10.21\r\nEncapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n\r\n").encode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(head + req_hdr + res_hdr + chunked)
        data = b""
        s.settimeout(2)
        try:
            while b"0\r\n\r\n" not in data and not data.startswith(b"ICAP/1.0 204"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
                if data.startswith(b"ICAP/1.0 204") and b"\r\n\r\n" in data:
                    break
        except socket.timeout:
            pass
    return data


def test_icap_blocks_malware_and_passes_clean(tmp_path):
    gw, events, responses = make_gateway(tmp_path)
    srv = IcapServer(("127.0.0.1", 0), gw.icap_decide, gw.max_body)
    serve_in_thread(srv)
    port = srv.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(f"OPTIONS icap://127.0.0.1:{port}/respmod ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n".encode())
            assert b"Methods: RESPMOD" in s.recv(4096)
        clean = icap_respmod(port, b"just a normal file", url="http://dl.example/report.txt", ctype="application/pdf")
        assert clean.startswith(b"ICAP/1.0 204")
        blocked = icap_respmod(port, EICAR)
        assert blocked.startswith(b"ICAP/1.0 200 OK") and b"HTTP/1.1 403 Forbidden" in blocked
        assert b"Descarga bloqueada" in blocked and b"eicar.com" in blocked
    finally:
        srv.shutdown()
    assert gw.quarantine.list()[0]["filename"] == "eicar.com"
    assert gw.quarantine.list()[0]["client_ip"] == "192.168.10.21"
    mal = next(e for e in events if e[0] == "file.malware")
    assert mal[2]["quarantined"] and mal[2]["source"] == "web" and responses == [("high", "192.168.10.21")]
    assert gw.view()["counters"]["blocked"] == 1


def test_html_pages_not_recorded_unless_detected(tmp_path):
    gw, _, _ = make_gateway(tmp_path)
    from fwpro.secure_file_gateway.icap import IcapRequest

    req = IcapRequest("RESPMOD", "x", {"allow": "204"}, b"GET http://a/ HTTP/1.1\r\n\r\n",
                      b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", b"<html>hi</html>", False)
    assert gw.icap_decide(req) == ("allow", None)
    assert gw.view()["recent"] == [] and gw.view()["counters"]["scanned"] == 1


def test_lan_file_from_suricata_filestore(tmp_path):
    gw, events, _ = make_gateway(tmp_path)
    import hashlib

    sha = hashlib.sha256(MARKER).hexdigest()
    path = tmp_path / "filestore" / sha[:2] / sha
    path.parent.mkdir(parents=True)
    path.write_bytes(MARKER)
    rec = {"event_type": "fileinfo", "src_ip": "192.168.10.21", "dest_ip": "192.168.20.5", "app_proto": "smb",
           "fileinfo": {"filename": "share\\eicar.com", "sha256": sha, "stored": True}}
    r = gw.on_fileinfo(rec, lambda ip: ip.startswith("192.168."))
    assert r.verdict == Verdict.MALICIOUS and not path.exists()  # extracted copy removed after scanning
    assert next(e for e in events if e[0] == "file.malware")[2]["source"] == "lan"


# ---------------------------------------------------------------------------- ransomware (SMB)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def smb(cmd, filename="", rename=None, src="192.168.10.35"):
    rec = {"event_type": "smb", "src_ip": src, "dest_ip": "192.168.20.5", "smb": {"command": cmd, "filename": filename}}
    if rename:
        rec["smb"]["rename"] = {"from": rename[0], "to": rename[1]}
    return rec


def test_ransom_note_triggers_immediately():
    m = SmbMonitor(lambda: RansomwareSettings(), Clock())
    f = m.observe(smb("SMB2_COMMAND_CREATE", "Contabilidad\\README_DECRYPT.txt"))
    assert f and "nota de rescate" in f.reasons[0] and f.ip == "192.168.10.35"


def test_mass_rename_to_ransomware_extension():
    clock = Clock()
    m = SmbMonitor(lambda: RansomwareSettings(), clock)
    findings = [m.observe(smb("SMB2_COMMAND_SET_INFO", rename=(f"f{i}.xlsx", f"f{i}.xlsx.locked"))) for i in range(5)]
    hit = next(f for f in findings if f)
    assert "extensión de ransomware" in " ".join(hit.reasons)
    assert sum(1 for f in findings if f) == 1  # one finding per window (anti-spam)


def test_normal_office_activity_is_quiet():
    clock = Clock()
    m = SmbMonitor(lambda: RansomwareSettings(), clock)
    for i in range(20):
        clock.t += 10
        assert m.observe(smb("SMB2_COMMAND_SET_INFO", rename=(f"~$tmp{i}.docx", f"informe{i}.docx"))) is None
        assert m.observe(smb("SMB2_COMMAND_WRITE", f"informe{i}.docx")) is None


def test_write_burst_threshold():
    m = SmbMonitor(lambda: RansomwareSettings(max_writes=50), Clock())
    results = [m.observe(smb("SMB2_COMMAND_WRITE", f"doc{i}.docx")) for i in range(60)]
    assert any(r and "escrituras SMB" in r.reasons[-1] for r in results)

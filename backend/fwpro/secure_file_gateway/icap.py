"""ICAP RESPMOD service for Squid (RFC 3507): the Secure File Gateway for web downloads (spec §21).

Squid sends each response it is allowed to adapt; the service extracts the body, scans it and
answers 204 (deliver unmodified) or a replacement 403 page (blocked + quarantined). Squid is
configured with bypass=on, so if this service is down, traffic is delivered unscanned instead of the
web stopping (spec §4, configurable through antivirus.fail_open for scan errors).

Only content Squid can see is scanned: clear-text HTTP, or HTTPS when TLS inspection is enabled
and the domain is not excluded. Everything else is NOT_INSPECTABLE by design (spec §34, §35).
"""

from __future__ import annotations

import html
import logging
import re
import socketserver
import threading
from collections.abc import Callable
from urllib.parse import unquote, urlsplit

log = logging.getLogger(__name__)

ISTAG = '"fwpro-sfg-1"'
_ENCAP = re.compile(r"(req-hdr|res-hdr|req-body|res-body|null-body|opt-body)=(\d+)")
_CD_FILENAME = re.compile(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)\"?", re.I)


class IcapRequest:
    def __init__(self, method: str, uri: str, headers: dict[str, str], req_hdr: bytes, res_hdr: bytes, body: bytes | None,
                 truncated: bool) -> None:
        self.method, self.uri, self.headers = method, uri, headers
        self.req_hdr, self.res_hdr, self.body, self.truncated = req_hdr, res_hdr, body, truncated

    @property
    def url(self) -> str | None:
        line = self.req_hdr.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        return parts[1] if len(parts) >= 2 else None

    @property
    def client_ip(self) -> str | None:
        return self.headers.get("x-client-ip")

    def _res_header(self, name: str) -> str | None:
        for line in self.res_hdr.decode("latin-1").split("\r\n")[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == name:
                return v.strip()
        return None

    @property
    def content_type(self) -> str:
        return (self._res_header("content-type") or "").split(";")[0].strip().lower()

    @property
    def filename(self) -> str | None:
        cd = self._res_header("content-disposition")
        if cd and (m := _CD_FILENAME.search(cd)):
            return unquote(m.group(1)).rsplit("/", 1)[-1][:255]
        if self.url:
            path = urlsplit(self.url).path
            name = unquote(path.rsplit("/", 1)[-1])
            return name[:255] or None
        return None


def _read_line(f) -> bytes:
    line = f.readline(65536)
    if not line:
        raise ConnectionError("client closed")
    return line


def read_request(f, max_body: int) -> IcapRequest | None:
    first = f.readline(65536)
    if not first or not first.strip():
        return None
    method, uri, _ = first.decode("latin-1").strip().split(" ", 2)
    headers: dict[str, str] = {}
    while True:
        line = _read_line(f)
        if line in (b"\r\n", b"\n"):
            break
        k, _, v = line.decode("latin-1").partition(":")
        headers[k.strip().lower()] = v.strip()
    offsets = _ENCAP.findall(headers.get("encapsulated", ""))
    req_hdr = res_hdr = b""
    body: bytes | None = None
    truncated = False
    # header sections are sized by the difference between consecutive offsets
    for i, (name, off) in enumerate(offsets):
        if name in ("req-hdr", "res-hdr"):
            end = int(offsets[i + 1][1])
            block = f.read(end - int(off))
            if name == "req-hdr":
                req_hdr = block
            else:
                res_hdr = block
        elif name in ("res-body", "req-body", "opt-body"):
            chunks: list[bytes] = []
            size = 0
            while True:
                size_line = _read_line(f).split(b";")[0].strip()
                n = int(size_line, 16)
                if n == 0:
                    _read_line(f)  # trailing CRLF
                    break
                data = f.read(n)
                f.read(2)
                if size + n <= max_body:
                    chunks.append(data)
                else:
                    truncated = True  # keep draining; the body is too large to scan
                size += n
            body = b"".join(chunks)
    return IcapRequest(method, uri, headers, req_hdr, res_hdr, body, truncated)


def _chunk(data: bytes) -> bytes:
    return (f"{len(data):x}\r\n".encode() + data + b"\r\n" if data else b"") + b"0\r\n\r\n"


def block_page(filename: str | None, reasons: list[str], sha256: str) -> bytes:
    items = "".join(f"<li>{html.escape(r)}</li>" for r in reasons[:6])
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Descarga bloqueada</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b1220;color:#f0efec;display:grid;place-items:center;min-height:90vh}}
main{{max-width:560px;background:#121b2e;border:1px solid #2a3550;border-radius:12px;padding:28px}}code{{color:#c3c2b7;word-break:break-all}}</style>
</head><body><main><h1>Descarga bloqueada</h1><p>El archivo <b>{html.escape(filename or "(sin nombre)")}</b> fue bloqueado por la
política de seguridad de la red y puesto en cuarentena.</p><ul>{items}</ul><p>SHA-256: <code>{sha256}</code></p>
<p>Si crees que es un error, contacta con el administrador indicando el SHA-256.</p></main></body></html>""".encode()


class IcapServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], decide: Callable[[IcapRequest], tuple[str, bytes | None]],
                 max_body: Callable[[], int]) -> None:
        self.decide = decide
        self.max_body = max_body
        super().__init__(address, _Handler)


class _Handler(socketserver.StreamRequestHandler):
    timeout = 300

    def handle(self) -> None:
        srv: IcapServer = self.server  # type: ignore[assignment]
        while True:  # ICAP connections are persistent
            try:
                req = read_request(self.rfile, srv.max_body())
            except (ConnectionError, ValueError, OSError):
                return
            if req is None:
                return
            if req.method == "OPTIONS":
                self.wfile.write(
                    b"ICAP/1.0 200 OK\r\nMethods: RESPMOD\r\nService: fwpro Secure File Gateway\r\nISTag: " + ISTAG.encode()
                    + b"\r\nAllow: 204\r\nMax-Connections: 200\r\nOptions-TTL: 3600\r\nEncapsulated: null-body=0\r\n\r\n")
                continue
            if req.method != "RESPMOD":
                self.wfile.write(b"ICAP/1.0 405 Method Not Allowed\r\nISTag: " + ISTAG.encode() + b"\r\nEncapsulated: null-body=0\r\n\r\n")
                continue
            try:
                action, page = srv.decide(req)
            except Exception:  # noqa: BLE001 - never break the user's download because of a bug here
                log.exception("ICAP decision failed")
                action, page = "allow", None
            if action == "block" and page is not None:
                hdr = (b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n"
                       b"Content-Length: " + str(len(page)).encode() + b"\r\nConnection: close\r\n\r\n")
                self.wfile.write(b"ICAP/1.0 200 OK\r\nISTag: " + ISTAG.encode()
                                 + f"\r\nEncapsulated: res-hdr=0, res-body={len(hdr)}\r\n\r\n".encode() + hdr + _chunk(page))
            elif "204" in req.headers.get("allow", ""):
                self.wfile.write(b"ICAP/1.0 204 No Content\r\nISTag: " + ISTAG.encode() + b"\r\nEncapsulated: null-body=0\r\n\r\n")
            else:  # client cannot take 204: echo the original response
                body = req.body or b""
                self.wfile.write(b"ICAP/1.0 200 OK\r\nISTag: " + ISTAG.encode()
                                 + f"\r\nEncapsulated: res-hdr=0, res-body={len(req.res_hdr)}\r\n\r\n".encode()
                                 + req.res_hdr + _chunk(body))
            self.wfile.flush()


def serve_in_thread(server: IcapServer) -> threading.Thread:
    t = threading.Thread(target=server.serve_forever, name="icap", daemon=True)
    t.start()
    return t

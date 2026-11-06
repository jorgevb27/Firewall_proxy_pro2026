"""Built-in application signatures (spec §17) and the classifier.

The catalog seeds the `applications` table; administrators can edit or extend it from the
dashboard because these indicators change over time. Notes on reliability:

* Domains owned by the vendor are reliable (HIGH). Some apps share CDNs (Facebook/Instagram on
  fbcdn.net): blocking one can affect the other, which is stated in the description.
* IP ranges are only listed where the vendor publishes them (Telegram, Microsoft Teams).
* Ports alone are weak evidence (LOW): many apps fall back to TCP/443.
* Nothing here can identify traffic that is encrypted end to end *by content*; classification is
  based on metadata (DNS name, TLS SNI, destination IP/port).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, ip_network

from fwpro.state.models import Application, Protocol


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class Evidence(StrEnum):
    """How the information was obtained (spec §65)."""

    OBSERVED = "OBSERVED"  # seen in the traffic itself (HTTP Host, TLS SNI)
    INFERRED = "INFERRED"  # deduced indirectly (a DNS query does not prove a connection)
    IDENTIFIED = "IDENTIFIED"  # matched to an application signature
    NOT_INSPECTABLE = "NOT_INSPECTABLE"


def _app(name, display, category, domains=(), networks=(), ports=(), description=""):
    return Application.model_validate(
        {
            "name": name,
            "display_name": display,
            "category": category,
            "domains": list(domains),
            "networks": list(networks),
            "ports": [{"protocol": p, "ports": list(r)} for p, r in ports],
            "description": description,
        }
    )


BUILTIN: tuple[Application, ...] = (
    _app("youtube", "YouTube", "video",
         ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com", "youtubei.googleapis.com"]),
    _app("netflix", "Netflix", "video", ["netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net"]),
    _app("whatsapp", "WhatsApp", "messaging", ["whatsapp.com", "whatsapp.net", "wa.me"],
         description="E2E cifrado: solo metadatos. Archivos siempre NOT_INSPECTABLE"),
    _app("telegram", "Telegram", "messaging",
         ["telegram.org", "t.me", "telegram.me", "telesco.pe", "tdesktop.com"],
         ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.20.0/22",
          "91.108.56.0/22", "91.105.192.0/23", "95.161.64.0/20", "149.154.160.0/20", "185.76.151.0/24"],
         description="Rangos publicados en core.telegram.org/resources/cidr.txt (revisar periodicamente)"),
    _app("facebook", "Facebook", "social",
         ["facebook.com", "fb.com", "facebook.net", "fbcdn.net", "fbsbx.com", "messenger.com"],
         description="fbcdn.net es compartido con Instagram"),
    _app("instagram", "Instagram", "social", ["instagram.com", "cdninstagram.com", "ig.me"],
         description="Tambien usa fbcdn.net (compartido con Facebook)"),
    _app("tiktok", "TikTok", "social",
         ["tiktok.com", "tiktokv.com", "tiktokcdn.com", "tiktokcdn-us.com", "byteoversea.com", "ibytedtos.com", "musical.ly"]),
    _app("spotify", "Spotify", "music", ["spotify.com", "scdn.co", "spotifycdn.com"]),
    _app("anydesk", "AnyDesk", "remote_access", ["anydesk.com"], ports=[("tcp", ["7070"])],
         description="Puede caer a TCP 443: bloquear tambien por dominio"),
    _app("teamviewer", "TeamViewer", "remote_access", ["teamviewer.com"], ports=[("tcp", ["5938"]), ("udp", ["5938"])],
         description="Puede caer a TCP 443: bloquear tambien por dominio"),
    _app("zoom", "Zoom", "conferencing", ["zoom.us", "zoom.com", "zoomgov.com"], ports=[("udp", ["8801-8810"])]),
    _app("teams", "Microsoft Teams", "conferencing", ["teams.microsoft.com", "teams.live.com"],
         ["13.107.64.0/18", "52.112.0.0/14", "52.122.0.0/15"], [("udp", ["3478-3481"])],
         description="Rangos de medios publicados por Microsoft para Teams"),
    _app("steam", "Steam", "gaming",
         ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamserver.net"],
         ports=[("udp", ["27015-27050"]), ("tcp", ["27015-27050"])]),
    _app("dropbox", "Dropbox", "storage",
         ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com", "dropboxstatic.com", "db.tt"]),
    _app("google-drive", "Google Drive", "storage", ["drive.google.com", "drive.usercontent.google.com", "googledrive.com"]),
)

# Endpoints used to bypass the internal resolver (spec §8).
DOH_DOMAINS: tuple[str, ...] = (
    "use-application-dns.net",  # Firefox canary: NXDOMAIN tells Firefox to disable automatic DoH
    "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "one.one.one.one",
    "dns.quad9.net", "doh.opendns.com", "dns.adguard.com", "dns.adguard-dns.com", "doh.cleanbrowsing.org",
    "dns.nextdns.io", "doh.dns.sb",
)
DOH_RESOLVER_IPS: tuple[str, ...] = (
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
)


@dataclass(frozen=True)
class AppMatch:
    application: str | None
    confidence: Confidence
    method: str  # domain | network | port | none


UNKNOWN = AppMatch(None, Confidence.UNKNOWN, "none")


class Classifier:
    def __init__(self, applications: list[Application] | tuple[Application, ...]) -> None:
        self._domains: dict[str, str] = {}
        self._networks = []
        self._ports: list[tuple[str, int, int, str]] = []
        for app in applications:
            for d in app.domains:
                self._domains.setdefault(d, app.name)
            for n in app.networks:
                self._networks.append((ip_network(n), app.name))
            for p in app.ports:
                for spec in p.ports:
                    lo, _, hi = spec.partition("-")
                    self._ports.append((p.protocol.value, int(lo), int(hi or lo), app.name))

    def by_domain(self, domain: str | None) -> AppMatch:
        if not domain:
            return UNKNOWN
        labels = domain.lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            app = self._domains.get(".".join(labels[i:]))
            if app:
                return AppMatch(app, Confidence.HIGH, "domain")
        return UNKNOWN

    def by_flow(self, ip: str | None, port: int | None = None, protocol: str | None = None) -> AppMatch:
        if ip:
            try:
                addr = IPv4Address(ip)
            except ValueError:
                addr = None
            if addr is not None:
                for net, app in self._networks:
                    if addr in net:
                        return AppMatch(app, Confidence.MEDIUM, "network")
        if port is not None and protocol in (Protocol.TCP.value, Protocol.UDP.value):
            for proto, lo, hi, app in self._ports:
                if proto == protocol and lo <= port <= hi:
                    return AppMatch(app, Confidence.LOW, "port")
        return UNKNOWN

    def classify(self, domain: str | None = None, ip: str | None = None, port: int | None = None,
                 protocol: str | None = None) -> AppMatch:
        match = self.by_domain(domain)
        return match if match.application else self.by_flow(ip, port, protocol)

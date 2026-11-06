"""Where each IOC type is enforced (spec §63). An IOC is only as effective as the place that can
observe it, so each type maps to the component that sees that kind of data:

  type         BLOCK                                       ALERT / MONITOR (detection)
  ip / cidr    nftables set ioc_block (+timeout)           Suricata ip rule
  domain       Unbound NXDOMAIN + proxy (dstdomain, SNI)   Suricata dns.query + tls.sni rules
  url          proxy url_regex (HTTP, or HTTPS inspected)  Suricata http.host + http.uri rule
  sha256/1/md5 antivirus scanner verdict MALICIOUS         scanner verdict SUSPICIOUS / event
  certificate  Suricata drop in IPS mode, alert otherwise  Suricata tls.cert_fingerprint rule
  filename     scanner verdict SUSPICIOUS + block          scanner reason

Expired IOCs are left out at render time; IP elements also carry a kernel timeout, so they expire
on time even between applies.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from fwpro.state.models import DesiredState, Ioc, IocAction, IocType, Severity4

SID_BASE = 9_200_000
_PRIORITY = {Severity4.CRITICAL: 1, Severity4.HIGH: 1, Severity4.WARNING: 2, Severity4.INFO: 3}


def _now(now: datetime | None) -> datetime:
    return now or datetime.now(timezone.utc)


def _iocs(state: DesiredState, now: datetime | None, types: set[IocType], actions: set[IocAction]) -> list[Ioc]:
    return [i for i in state.active_iocs(_now(now)) if i.type in types and i.action in actions]


def block_ips(state: DesiredState, now: datetime | None = None) -> list[tuple[str, int | None]]:
    out = []
    n = _now(now)
    for i in _iocs(state, n, {IocType.IP}, {IocAction.BLOCK}):
        exp = i.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        out.append((i.value, None if exp is None else max(1, int((exp - n).total_seconds()))))
    return out


def block_domains(state: DesiredState, now: datetime | None = None) -> list[str]:
    return [i.value for i in _iocs(state, now, {IocType.DOMAIN}, {IocAction.BLOCK})]


def url_regex(url: str) -> str:
    """Anchored Squid url_regex for an IOC URL (scheme + host + path prefix)."""
    return "^" + re.escape(url)


def block_urls(state: DesiredState, now: datetime | None = None) -> list[str]:
    return [url_regex(i.value) for i in _iocs(state, now, {IocType.URL}, {IocAction.BLOCK})]


def sid_for(ioc: Ioc, k: int = 0) -> int:
    return SID_BASE + ioc.id * 4 + k


def ioc_id_from_sid(sid: int) -> int | None:
    return (sid - SID_BASE) // 4 if SID_BASE <= sid < SID_BASE + 4 * 10_000_000 else None


def _msg(ioc: Ioc) -> str:
    text = re.sub(r"[;\"\\]", " ", ioc.description or ioc.value)[:80]
    return f"FWPRO IOC {ioc.id} {ioc.type.value} {text}"


def suricata_rules(state: DesiredState, now: datetime | None = None, *, ips_mode: bool = False) -> list[str]:
    rules: list[str] = []
    for i in state.active_iocs(_now(now)):
        prio = _PRIORITY[i.severity] if i.action != IocAction.MONITOR else 3
        meta = f'msg:"{_msg(i)}"; classtype:trojan-activity; priority:{prio};'
        if i.type == IocType.IP:
            rules.append(f"alert ip {i.value} any <> $HOME_NET any ({meta} sid:{sid_for(i)}; rev:1;)")
        elif i.type == IocType.DOMAIN:
            rules.append(f'alert dns $HOME_NET any -> any any ({meta} dns.query; dotprefix; content:".{i.value}"; endswith; nocase; sid:{sid_for(i, 0)}; rev:1;)')
            rules.append(f'alert tls $HOME_NET any -> any any ({meta} tls.sni; dotprefix; content:".{i.value}"; endswith; nocase; sid:{sid_for(i, 1)}; rev:1;)')
        elif i.type == IocType.URL:
            host_path = i.value.split("://", 1)[1]
            host, _, path = host_path.partition("/")
            host = host.split(":")[0]
            path_rule = f' http.uri; content:"/{path}"; startswith;' if path else ""
            # http.host is already lowercased by Suricata and rejects `nocase` (found with suricata -T)
            rules.append(f'alert http $HOME_NET any -> any any ({meta} http.host; content:"{host}";{path_rule} sid:{sid_for(i)}; rev:1;)')
        elif i.type == IocType.CERTIFICATE:
            verb = "drop" if ips_mode and i.action == IocAction.BLOCK else "alert"
            rules.append(f'{verb} tls any any -> any any ({meta} tls.cert_fingerprint; content:"{i.value}"; sid:{sid_for(i)}; rev:1;)')
    return rules


def file_iocs(state: DesiredState, now: datetime | None = None) -> tuple[dict[str, Ioc], dict[str, Ioc]]:
    """(hash -> IOC, lowercase filename -> IOC) for the antivirus scanner."""
    hashes, names = {}, {}
    for i in state.active_iocs(_now(now)):
        if i.type in (IocType.SHA256, IocType.SHA1, IocType.MD5):
            hashes[i.value] = i
        elif i.type == IocType.FILENAME:
            names[i.value] = i
    return hashes, names

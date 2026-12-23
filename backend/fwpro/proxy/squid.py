"""Render squid.conf + domain list files from the DesiredState (spec §15, §16).

Policy model:
* HTTP (explicit proxy and transparent port 80) and explicit CONNECT are decided by `http_access`
  with `dstdomain`.
* Transparent HTTPS (optional) is decided by `ssl_bump` with `ssl::server_name` (the SNI): peek at
  step 1, then splice (allow, never decrypted) or terminate (block). Squid insists on a certificate
  on an ssl-bump port even though peek/splice/terminate never presents it; the agent provides a
  locally generated one (see agent.services.ensure_proxy_certificate).
* Each rule line ends with an `annotate_transaction` ACL. ACLs are evaluated left to right and the
  first matching line wins, so the annotation records exactly the rule that decided the request;
  it is written to the access log (`fwpro_rule`) for the navigation report.

Limitations stated in the docs: without TLS inspection a blocked HTTPS site shows a connection
error, not a block page; clients using ECH or QUIC bypass SNI filtering (block QUIC in firewall
settings); proxied connections leave from the gateway, so PBR is re-applied with tcp_outgoing_mark.
"""

from __future__ import annotations

from dataclasses import dataclass

from fwpro.ioc import enforce as ioc_enforce
from fwpro.multiwan.policy import WanRuntime, effective_wans
from fwpro.state.models import DesiredState, PbrRule, Protocol, ProxyAction, ProxyRule, Schedule, Weekday

SQUID_CONF = "/etc/squid/squid.conf"
LIST_DIR = "/etc/squid/fwpro"
CERT_PATH = f"{LIST_DIR}/proxy-ca.pem"
INSPECTION_CA = f"{LIST_DIR}/inspection-ca.pem"  # key + cert, used to sign per-site certificates
INSPECTION_CA_PUBLIC = f"{LIST_DIR}/inspection-ca.crt"  # what clients must trust
CERTGEN = "/usr/lib/squid/security_file_certgen"
SSL_DB = "/var/lib/squid/ssl_db"
ICAP_PORT = 1344
ACCESS_LOG = "/var/log/squid/fwpro-access.log"

# Space separated (Squid writes "\t" literally, it does not expand escapes in logformat). No field
# can contain a space: the user name, the only free-text field, is URL-encoded (%#un). Parsed by
# fwpro.navigation.parsers.parse_squid_line; "-" means not available.
LOGFORMAT = (
    "%ts.%03tu %>a %>eui %#un %rm %>rd %ssl::>sni %<a %<p %>st %<st %Ss %>Hs %{fwpro_rule}note %>lp"
)

_DAY_LETTERS = {
    Weekday.SUNDAY: "S", Weekday.MONDAY: "M", Weekday.TUESDAY: "T", Weekday.WEDNESDAY: "W",
    Weekday.THURSDAY: "H", Weekday.FRIDAY: "F", Weekday.SATURDAY: "A",
}


def minimal_domains(domains) -> list[str]:
    """Drop entries covered by a parent domain in the same list: Squid rejects or warns about
    `.example.com` together with `www.example.com`."""
    unique = sorted(set(domains), key=lambda d: (d.count("."), d))
    kept: set[str] = set()
    for d in unique:
        labels = d.split(".")
        if not any(".".join(labels[i:]) in kept for i in range(1, len(labels))):
            kept.add(d)
    return sorted(kept)


def rule_domains(state: DesiredState, rule: ProxyRule) -> list[str]:
    domains = list(rule.domains)
    for name in rule.domain_lists:
        if (dl := state.domain_list(name)) is not None:
            domains += dl.domains
    for name in rule.applications:
        if (app := state.application(name)) is not None:
            domains += app.domains
    return minimal_domains(domains)


def resolvers(state: DesiredState) -> list[str]:
    """Name servers for Squid, never the host's /etc/resolv.conf: systemd-resolved ties its servers to
    a card, and stops answering when Internet moves to another one. Besides, Squid rejects (409) an
    intercepted HTTPS connection whose address is not among those it resolves for the same name, so it
    must share the resolver, and its cache, with the clients."""
    if state.dns.enabled:
        return ["127.0.0.1"]
    servers = state.dns.upstream or [ip for w in state.wans if w.enabled for ip in w.dns]
    return [str(ip) for ip in servers] or ["1.1.1.1", "8.8.8.8"]


def _time_acl(s: Schedule) -> str:
    days = "".join(_DAY_LETTERS[d] for d in Weekday if d in s.days)
    return f"time {days} {s.start}-{s.end}"


@dataclass(frozen=True)
class SquidBundle:
    files: dict[str, str]  # absolute path -> content

    @property
    def conf(self) -> str:
        return next(v for k, v in self.files.items() if k.endswith("squid.conf"))


def _pbr_sources(state: DesiredState, rule: PbrRule) -> list[str] | None:
    """Squid ACL values for a PBR rule, or None if the rule cannot be expressed in Squid."""
    if rule.dst is not None or rule.dst_ports or rule.protocol != Protocol.ANY:
        return None
    if rule.src_mac:
        return ["arp", rule.src_mac]
    if rule.src:
        return ["src", str(rule.src)]
    if rule.in_interface:
        nets = [str(l.network) for l in state.lans if l.interface == rule.in_interface]
        return ["src", *nets] if nets else None
    return None


def render_squid(state: DesiredState, runtime: WanRuntime | None = None, *, conf_path: str = SQUID_CONF,
                 list_dir: str = LIST_DIR, cert_path: str = CERT_PATH, access_log: str = ACCESS_LOG,
                 inspection_ca: str = INSPECTION_CA) -> SquidBundle:
    p = state.proxy
    files: dict[str, str] = {}
    lines: list[str] = [
        # No version number here: identical policy must render identical bytes, so that an apply
        # that does not change the proxy does not reload it.
        "# Generated by fwpro. Do not edit.",
        f"http_port {p.explicit_port}",
        f"http_port {p.http_intercept_port} intercept",
    ]
    av = state.antivirus
    inspect = p.https_sni_filter and av.enabled and av.tls_inspection
    if inspect:
        # TLS inspection (spec §34): per-site certificates signed by the local inspection CA.
        lines += [
            f"https_port {p.https_intercept_port} intercept ssl-bump tls-cert={inspection_ca} "
            "generate-host-certificates=on dynamic_cert_mem_cache_size=16MB name=tls_intercept",
            f"sslcrtd_program {CERTGEN} -s {SSL_DB} -M 16MB",
            "sslcrtd_children 8 startup=1 idle=1",
        ]
    elif p.https_sni_filter:
        lines.append(
            f"https_port {p.https_intercept_port} intercept ssl-bump tls-cert={cert_path} "
            "generate-host-certificates=off name=tls_intercept"
        )
    lines += [
        "visible_hostname fwpro-proxy",
        f"cache_mem {p.cache_mem_mb} MB",
        "maximum_object_size_in_memory 1 MB",
        "forwarded_for delete",
        "httpd_suppress_version_string on",
        "dns_nameservers " + " ".join(resolvers(state)),
        f"logformat fwpro {LOGFORMAT}",
        f"access_log stdio:{access_log} fwpro",
        "",
        "acl localnet src " + " ".join(str(l.network) for l in state.lans),
        "acl SSL_ports port 443",
        "acl Safe_ports port 80 443 21 1025-65535",
        "acl CONNECT method CONNECT",
    ]
    if p.https_sni_filter:
        lines += ["acl tls_intercept myportname tls_intercept", "acl step1 at_step SslBump1"]

    http_access = [
        "http_access deny !Safe_ports",
        "http_access deny CONNECT !SSL_ports",
        "http_access allow localhost manager",
        "http_access deny manager",
        "http_access deny !localnet",
    ]
    ssl_bump: list[str] = ["ssl_bump peek step1"] if p.https_sni_filter else []
    # IOC blocks (spec §63) come before any administrator rule.
    ioc_domains = minimal_domains(ioc_enforce.block_domains(state))
    if ioc_domains:
        path = f"{list_dir}/ioc_domains.txt"
        files[path] = "".join(f".{d}\n" for d in ioc_domains)
        lines.append(f'acl ioc_dst dstdomain "{path}"')
        lines.append("acl ioc_note annotate_transaction fwpro_rule=ioc")
        http_access.append("http_access deny ioc_dst ioc_note")
        if p.https_sni_filter:
            lines.append(f'acl ioc_sni ssl::server_name "{path}"')
            ssl_bump.append("ssl_bump terminate ioc_sni ioc_note")
    ioc_urls = ioc_enforce.block_urls(state)
    if ioc_urls:
        path = f"{list_dir}/ioc_urls.txt"
        files[path] = "\n".join(ioc_urls) + "\n"
        lines.append(f'acl ioc_url url_regex -i "{path}"')
        http_access.append("http_access deny ioc_url")
    if p.https_sni_filter:
        # Intercepted TLS reaches http_access as a fake CONNECT to an IP, before the SNI is known.
        # The policy for it is applied by the ssl_bump lines below.
        http_access.append("http_access allow tls_intercept")

    # PBR for proxied traffic
    eff = effective_wans(state, runtime or WanRuntime.all_healthy(state))
    marks: list[str] = []
    for rule in sorted(state.pbr_rules, key=lambda r: (r.order, r.id)):
        if not (rule.enabled and p.apply_pbr_marks):
            continue
        sources = _pbr_sources(state, rule)
        wan = state.wan(rule.wan_id)
        if sources is None or wan is None:
            continue
        acl = f"pbr{rule.id}"
        if wan.enabled and wan.id in eff.usable_ids:
            lines.append(f"acl {acl} {' '.join(sources)}")
            marks.append(f"tcp_outgoing_mark {wan.fwmark:#x} {acl}")
        elif not rule.fallback:  # same semantics as the nftables PBR drop
            lines.append(f"acl {acl} {' '.join(sources)}")
            http_access.append(f"http_access deny {acl}")
            if p.https_sni_filter:
                ssl_bump.append(f"ssl_bump terminate {acl}")

    for rule in sorted(state.proxy_rules, key=lambda r: (r.order, r.id)):
        if not rule.enabled:
            continue
        rid = f"r{rule.id}"
        http_acls, tls_acls = [], []
        sources = [str(n) for n in rule.src_networks]
        for g in rule.src_groups:
            sources += state.group_addresses(g)
        if rule.src_groups or rule.src_networks:
            if not sources:
                continue  # selector present but empty: the rule can never match
            lines.append(f"acl {rid}_src src {' '.join(dict.fromkeys(sources))}")
            http_acls.append(f"{rid}_src")
            tls_acls.append(f"{rid}_src")
        if rule.schedule and (sched := state.schedule(rule.schedule)) is not None:
            lines.append(f"acl {rid}_time {_time_acl(sched)}")
            http_acls.append(f"{rid}_time")
            tls_acls.append(f"{rid}_time")
        if rule.domains or rule.domain_lists or rule.applications:
            domains = rule_domains(state, rule)
            if not domains:
                continue
            path = f"{list_dir}/rule_{rule.id}.txt"
            files[path] = "".join(f".{d}\n" for d in domains)
            lines.append(f'acl {rid}_dst dstdomain "{path}"')
            http_acls.append(f"{rid}_dst")
            if p.https_sni_filter:
                lines.append(f'acl {rid}_sni ssl::server_name "{path}"')
                tls_acls.append(f"{rid}_sni")
        lines.append(f"acl {rid}_note annotate_transaction fwpro_rule={rule.id}")
        verb = "allow" if rule.action == ProxyAction.ALLOW else "deny"
        http_access.append(f"http_access {verb} {' '.join(http_acls + [f'{rid}_note'])}")
        if p.https_sni_filter:
            if rule.action == ProxyAction.ALLOW:
                # with inspection, allowed traffic is decrypted (and scanned) unless excluded
                verb, extra = ("bump", ["!tls_nobump"]) if inspect else ("splice", [])
            else:
                verb, extra = "terminate", []  # deny rules apply even to excluded domains
            ssl_bump.append(f"ssl_bump {verb} {' '.join(tls_acls + extra + [f'{rid}_note'])}")

    lines.append("acl default_note annotate_transaction fwpro_rule=default")
    default_allow = p.default_action == ProxyAction.ALLOW
    http_access.append(f"http_access {'allow' if default_allow else 'deny'} localnet default_note")
    http_access.append("http_access deny all")
    if inspect:
        excluded = list(av.tls_excluded_domains)
        for name in av.tls_excluded_lists:
            if (dl := state.domain_list(name)) is not None:
                excluded += dl.domains
        path = f"{list_dir}/tls_nobump.txt"
        files[path] = "".join(f".{d}\n" for d in minimal_domains(excluded))
        lines.append(f'acl tls_nobump ssl::server_name "{path}"')
        ssl_bump.append("ssl_bump splice tls_nobump default_note")  # never decrypted (spec §34 exclusions)
        ssl_bump.append(f"ssl_bump {'bump' if default_allow else 'terminate'} all default_note")
    elif p.https_sni_filter:
        ssl_bump.append(f"ssl_bump {'splice' if default_allow else 'terminate'} all default_note")


    # Secure File Gateway (spec §21): responses are scanned by fwpro's ICAP service.
    icap: list[str] = []
    if av.enabled and av.scan_web_downloads:
        icap = [
            "icap_enable on",
            "icap_send_client_ip on",
            "icap_preview_enable off",
            f"icap_service fwpro_av respmod_precache bypass={'on' if av.fail_open else 'off'} icap://127.0.0.1:{ICAP_PORT}/respmod",
            "acl fwpro_av_skip rep_mime_type -i ^video/ ^audio/ ^image/ ^text/css",
            "adaptation_access fwpro_av deny fwpro_av_skip",
            "adaptation_access fwpro_av allow all",
        ]

    conf = "\n".join(lines + [""] + http_access + [""] + ssl_bump + [""] + marks + [""] + icap) + "\n"
    files[conf_path] = conf
    return SquidBundle(files)

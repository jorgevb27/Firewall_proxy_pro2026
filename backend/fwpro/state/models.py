"""Pydantic models describing the full desired configuration of the gateway.

Every string that ends up inside an nftables ruleset or an `ip` command is constrained by a
strict pattern here. The compiler relies on this: it never escapes, it only formats values that
were already validated.

Phase 1 is IPv4-only. IPv6 is not routed: the forward chain policy drops it.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

__all__ = [
    "Ioc",
    "IocAction",
    "IocType",
    "ResponseMode",
    "SandboxProvider",
    "SandboxSettings",
    "normalize_ioc",
    "AntivirusSettings",
    "RansomwareSettings",
    "IdsMode",
    "ResponseAction",
    "ResponsePolicy",
    "SecuritySettings",
    "Severity4",
    "MonitoringSettings",
    "AddressGroup",
    "AppPorts",
    "Application",
    "DnsSettings",
    "DomainList",
    "LocalRecord",
    "ProxyAction",
    "ProxyRule",
    "ProxySettings",
    "Schedule",
    "Vlan",
    "Weekday",
    "normalize_domain",
    "Action",
    "BalanceBy",
    "Chain",
    "Device",
    "DeviceBinding",
    "DeviceStatus",
    "DesiredState",
    "FailbackMode",
    "FirewallRule",
    "FirewallSettings",
    "HealthCheck",
    "Interface",
    "InterfaceRole",
    "Lan",
    "MultiWanMode",
    "MultiWanPolicy",
    "NatRule",
    "NatType",
    "PbrRule",
    "Protocol",
    "StaticRoute",
    "Wan",
    "normalize_mac",
]

_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$")


def normalize_mac(value: str) -> str:
    """Return a MAC as lowercase colon-separated, accepting `-`, `:` or no separator."""
    v = value.strip().lower()
    if not _MAC_RE.match(v):
        raise ValueError(f"invalid MAC address: {value!r}")
    digits = v.replace(":", "").replace("-", "")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def _check_port_spec(value: str) -> str:
    parts = [int(p) for p in value.split("-")]
    if any(not 1 <= p <= 65535 for p in parts):
        raise ValueError(f"port out of range: {value}")
    if len(parts) == 2 and parts[0] >= parts[1]:
        raise ValueError(f"invalid port range: {value}")
    return value


# Linux IFNAMSIZ is 16 including the NUL terminator.
IfName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}$")]
Slug = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,31}$")]
Label = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9 _.,:/()#\-]{0,64}$")]
Hostname = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9]([A-Za-z0-9\-]{0,62})(\.[A-Za-z0-9\-]{1,63})*$")]
Mac = Annotated[str, AfterValidator(normalize_mac)]
PortSpec = Annotated[str, StringConstraints(pattern=r"^\d{1,5}(-\d{1,5})?$"), AfterValidator(_check_port_spec)]
Port = Annotated[int, Field(ge=1, le=65535)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class InterfaceRole(StrEnum):
    WAN = "wan"
    LAN = "lan"
    DMZ = "dmz"
    MGMT = "mgmt"


class Interface(_Model):
    name: IfName
    role: InterfaceRole
    description: Label = ""


class Lan(_Model):
    name: Slug
    interface: IfName
    network: IPv4Network
    gateway: IPv4Address
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    manage_address: bool = True  # the agent assigns gateway/prefix to the interface

    @model_validator(mode="after")
    def _gateway_in_network(self) -> Lan:
        if self.gateway not in self.network:
            raise ValueError(f"gateway {self.gateway} is not inside {self.network}")
        return self


class TcpTarget(_Model):
    host: IPv4Address
    port: Port


class HealthCheck(_Model):
    """A WAN is only healthy when *every* configured probe passes (spec §10).

    A gateway answering ping is not enough: the probes target public hosts through the WAN.
    """

    icmp_targets: list[IPv4Address] = Field(
        default_factory=lambda: [IPv4Address("1.1.1.1"), IPv4Address("8.8.8.8")], min_length=1
    )
    ping_count: int = Field(default=5, ge=1, le=20)
    dns_server: IPv4Address | None = IPv4Address("1.1.1.1")
    dns_query: Hostname = "www.google.com"
    https_host: Hostname | None = "www.google.com"
    tcp_targets: list[TcpTarget] = Field(default_factory=list)
    interval_s: int = Field(default=10, ge=2, le=300)
    timeout_s: float = Field(default=2.0, gt=0, le=10)
    fail_threshold: int = Field(default=3, ge=1, le=20)
    recover_threshold: int = Field(default=5, ge=1, le=50)
    max_loss_pct: float = Field(default=40.0, ge=0, le=100)
    max_latency_ms: float = Field(default=800.0, gt=0)


class Wan(_Model):
    id: int = Field(ge=1, le=200)
    name: Slug
    interface: IfName
    gateway: IPv4Address
    address: IPv4Interface | None = None  # None = obtained by DHCP
    manage_address: bool = False  # True = the agent assigns `address`; False = the host already has it
    dns: list[IPv4Address] = Field(default_factory=list)
    priority: int = Field(default=1, ge=1, le=100)  # 1 = preferred
    weight: int = Field(default=1, ge=1, le=100)
    bandwidth_down_mbps: int = Field(default=100, ge=1)
    bandwidth_up_mbps: int = Field(default=100, ge=1)
    enabled: bool = True
    health: HealthCheck = Field(default_factory=HealthCheck)

    @property
    def fwmark(self) -> int:
        return 0x100 + self.id

    @property
    def table(self) -> int:
        return 100 + self.id


class MultiWanMode(StrEnum):
    FAILOVER = "failover"
    LOAD_BALANCE = "load_balance"


class FailbackMode(StrEnum):
    AUTO = "auto"
    MANUAL = "manual"


class BalanceBy(StrEnum):
    CONNECTION = "connection"  # every new connection is placed by weight, then pinned via ct mark
    SOURCE = "source"  # a device always uses the same WAN (hash of source IP)


class MultiWanPolicy(_Model):
    mode: MultiWanMode = MultiWanMode.FAILOVER
    failback: FailbackMode = FailbackMode.AUTO
    failback_delay_s: int = Field(default=60, ge=0, le=3600)
    balance_by: BalanceBy = BalanceBy.CONNECTION
    flush_conntrack_on_failover: bool = True


class Protocol(StrEnum):
    ANY = "any"
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"


class StaticRoute(_Model):
    destination: IPv4Network
    gateway: IPv4Address | None = None
    interface: IfName | None = None
    metric: int = Field(default=100, ge=0, le=65535)

    @model_validator(mode="after")
    def _has_nexthop(self) -> StaticRoute:
        if self.gateway is None and self.interface is None:
            raise ValueError("static route needs a gateway or an interface")
        return self


class _Match(_Model):
    """Common traffic selectors shared by PBR, NAT and filter rules."""

    src: IPv4Network | None = None
    dst: IPv4Network | None = None
    src_mac: Mac | None = None
    protocol: Protocol = Protocol.ANY
    dst_ports: list[PortSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _ports_need_l4(self) -> _Match:
        if self.dst_ports and self.protocol not in (Protocol.TCP, Protocol.UDP):
            raise ValueError("dst_ports requires protocol tcp or udp")
        return self


class PbrRule(_Match):
    id: int = Field(ge=1)
    order: int = 100
    in_interface: IfName | None = None
    wan_id: int
    fallback: bool = True  # if the WAN is down: True = use the remaining healthy WANs, False = drop
    enabled: bool = True
    comment: Label = ""


class NatType(StrEnum):
    MASQUERADE = "masquerade"
    SNAT = "snat"
    DNAT = "dnat"  # also port forward
    ONE_TO_ONE = "one_to_one"


class NatRule(_Match):
    id: int = Field(ge=1)
    type: NatType
    wan_id: int | None = None
    to_address: IPv4Address | None = None
    to_port: Port | None = None
    reflection: bool = False  # NAT loopback for DNAT: LAN clients reach the service via the WAN IP
    enabled: bool = True
    comment: Label = ""

    @model_validator(mode="after")
    def _check_type(self) -> NatRule:
        if self.type in (NatType.SNAT, NatType.DNAT, NatType.ONE_TO_ONE) and self.to_address is None:
            raise ValueError(f"{self.type} requires to_address")
        if self.type in (NatType.DNAT, NatType.ONE_TO_ONE, NatType.MASQUERADE, NatType.SNAT) and self.wan_id is None:
            raise ValueError(f"{self.type} requires wan_id")
        if self.type == NatType.ONE_TO_ONE and (self.dst is None or self.dst.prefixlen != 32):
            raise ValueError("one_to_one requires dst = the public /32 address")
        if self.to_port is not None and self.type != NatType.DNAT:
            raise ValueError("to_port is only valid for dnat")
        if self.to_port is not None and self.protocol not in (Protocol.TCP, Protocol.UDP):
            raise ValueError("to_port requires protocol tcp or udp")
        return self


class Chain(StrEnum):
    INPUT = "input"
    FORWARD = "forward"
    OUTPUT = "output"


class Action(StrEnum):
    ACCEPT = "accept"
    DROP = "drop"
    REJECT = "reject"
    LOG = "log"  # log and continue evaluation
    QUARANTINE = "quarantine"  # drop and put the source in the dynamic quarantine (spec §5)


class FirewallRule(_Match):
    id: int = Field(ge=1)
    chain: Chain = Chain.FORWARD
    order: int = 100
    in_interface: IfName | None = None
    out_interface: IfName | None = None
    src_group: Slug | None = None
    dst_group: Slug | None = None
    schedule: Slug | None = None
    # Match traffic to these applications' IP ranges / ports. Domain-only signatures cannot be
    # enforced here (nftables sees IPs): those are blocked through DNS and the proxy.
    applications: list[Slug] = Field(default_factory=list)
    action: Action
    log: bool = False
    enabled: bool = True
    comment: Label = ""

    @model_validator(mode="after")
    def _applications_exclusive(self) -> FirewallRule:
        if self.applications and (self.dst is not None or self.dst_ports or self.protocol != Protocol.ANY):
            raise ValueError("a rule matching applications cannot also set dst, protocol or dst_ports")
        return self


class DeviceStatus(StrEnum):
    UNKNOWN = "unknown"
    AUTHORIZED = "authorized"
    BLOCKED = "blocked"
    QUARANTINED = "quarantined"


class Device(_Model):
    mac: Mac
    ip: IPv4Address | None = None
    hostname: Label = ""
    status: DeviceStatus = DeviceStatus.UNKNOWN
    # Bandwidth limits (spec §19 "Limitar velocidad"), shaped with tc HTB at the LAN boundary.
    down_kbps: int | None = Field(default=None, ge=64, le=10_000_000)
    up_kbps: int | None = Field(default=None, ge=64, le=10_000_000)


class DeviceBinding(StrEnum):
    IP_MAC = "ip_mac"  # authorized = exact (IP, MAC) pair: anti-spoofing, needs fixed IPs/DHCP reservations
    MAC = "mac"  # authorized = MAC only: works with dynamic DHCP, weaker against spoofing
    # authorized = IP only. Required when an L3 switch routes the VLANs: the gateway then only sees
    # the switch's MAC, so MAC-based checks would block everyone.
    IP = "ip"


class FirewallSettings(_Model):
    deny_unknown_devices: bool = True
    device_binding: DeviceBinding = DeviceBinding.IP_MAC
    # What an authorized LAN device may do towards the WANs when no filter rule matched.
    authorized_default_internet: bool = True
    management_cidrs: list[IPv4Network] = Field(min_length=1)
    management_ports: list[Port] = Field(default_factory=lambda: [22, 443, 8000])
    allow_ping_from_lan: bool = True
    allow_ping_from_wan: bool = False
    allow_lan_dns: bool = True
    allow_lan_dhcp: bool = True
    allow_lan_ntp: bool = True
    inter_lan_forwarding: bool = False
    # Bridges of the control-plane containers (Docker). Their traffic crosses the forward hook (and,
    # with br_netfilter, even container-to-container traffic): without this the API could not reach
    # PostgreSQL, Telegram or SMTP once the ruleset is loaded. IOC and dynamic blocks still apply.
    container_interfaces: list[Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,13}\*?$")]] = Field(
        default_factory=lambda: ["docker0", "br-*"], max_length=16)
    enforce_internal_dns: bool = False
    internal_dns_servers: list[IPv4Address] = Field(default_factory=list)
    quarantine_allowed: list[IPv4Network] = Field(default_factory=list)
    log_dropped: bool = True
    # Anti-bypass (spec §8)
    block_quic: bool = False  # drop UDP/443 to the WANs so browsers fall back to TCP (visible to the proxy)
    block_doh_resolvers: bool = False  # drop 443/853 to well-known public DoH/DoT resolver IPs

    @model_validator(mode="after")
    def _dns_enforcement(self) -> FirewallSettings:
        if self.enforce_internal_dns and not self.internal_dns_servers and not self.allow_lan_dns:
            raise ValueError("enforce_internal_dns needs internal_dns_servers or allow_lan_dns")
        return self


# ---------------------------------------------------------------------------- phase 2: VLAN, ACL objects

_DOMAIN_RE = re.compile(r"^([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]$")


def normalize_domain(value: str) -> str:
    """Lowercase, strip `*.`/leading dot/trailing dot. A domain always covers its subdomains."""
    v = value.strip().lower().rstrip(".")
    for prefix in ("*.", "."):
        if v.startswith(prefix):
            v = v[len(prefix) :]
    if len(v) > 253 or not _DOMAIN_RE.match(v):
        raise ValueError(f"invalid domain: {value!r}")
    return v


Domain = Annotated[str, AfterValidator(normalize_domain)]
HHMM = Annotated[str, StringConstraints(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]
# Free text for objects whose description never reaches a ruleset or a service config.
Description = Annotated[str, StringConstraints(max_length=500)]


class Vlan(_Model):
    """802.1Q sub-interface created and owned by the agent on top of a trunk interface."""

    vlan_id: int = Field(ge=1, le=4094)
    parent: IfName
    name: IfName
    description: Label = ""


class AddressGroup(_Model):
    """A named set of networks and devices ("Grupo" in the spec), usable by firewall and proxy rules.

    Devices are listed by MAC and resolved to their reserved IP at compile time, so a device keeps
    its group membership when its IP reservation changes.
    """

    name: Slug
    networks: list[IPv4Network] = Field(default_factory=list)
    device_macs: list[Mac] = Field(default_factory=list)
    description: Description = ""


class Weekday(StrEnum):
    MONDAY = "Monday"
    TUESDAY = "Tuesday"
    WEDNESDAY = "Wednesday"
    THURSDAY = "Thursday"
    FRIDAY = "Friday"
    SATURDAY = "Saturday"
    SUNDAY = "Sunday"


class Schedule(_Model):
    """Local-time window. A window crossing midnight must be split into two schedules."""

    name: Slug
    days: list[Weekday] = Field(min_length=1)
    start: HHMM
    end: HHMM

    @model_validator(mode="after")
    def _ordered(self) -> Schedule:
        if self.end <= self.start:
            raise ValueError("end must be after start (split overnight windows into two schedules)")
        return self


class DomainList(_Model):
    """A navigation category or custom black/white list. Entries cover their subdomains."""

    name: Slug
    description: Description = ""
    domains: list[Domain] = Field(default_factory=list)


class AppPorts(_Model):
    protocol: Protocol
    ports: list[PortSpec] = Field(min_length=1)

    @model_validator(mode="after")
    def _l4(self) -> AppPorts:
        if self.protocol not in (Protocol.TCP, Protocol.UDP):
            raise ValueError("application ports need protocol tcp or udp")
        return self


class Application(_Model):
    """Application signature (spec §17). Each indicator type has a different reliability:
    owned domains -> HIGH, published IP ranges -> HIGH/MEDIUM, ports alone -> LOW."""

    name: Slug
    display_name: Label = ""
    category: Slug = "other"
    domains: list[Domain] = Field(default_factory=list)
    networks: list[IPv4Network] = Field(default_factory=list)
    ports: list[AppPorts] = Field(default_factory=list)
    description: Description = ""


class ProxyAction(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class ProxyRule(_Model):
    """Ordered web access rule, first match wins. Every non-empty selector must match;
    an empty destination means "any site"."""

    id: int = Field(ge=1)
    order: int = 100
    src_groups: list[Slug] = Field(default_factory=list)
    src_networks: list[IPv4Network] = Field(default_factory=list)
    schedule: Slug | None = None
    domain_lists: list[Slug] = Field(default_factory=list)
    applications: list[Slug] = Field(default_factory=list)
    domains: list[Domain] = Field(default_factory=list)
    action: ProxyAction
    enabled: bool = True
    comment: Label = ""


class ProxySettings(_Model):
    enabled: bool = False
    explicit_port: Port = 3128
    http_intercept_port: Port = 3129
    https_intercept_port: Port = 3130
    transparent_http: bool = True
    # Transparent HTTPS without decryption: Squid reads the SNI and splices (allows, untouched) or
    # terminates (blocks) the TLS connection. No certificate is ever shown to clients. Requires
    # squid built with OpenSSL (Debian package squid-openssl). Clients see a connection error,
    # not a block page: a page would require TLS inspection (phase 5).
    https_sni_filter: bool = False
    default_action: ProxyAction = ProxyAction.ALLOW
    exempt_sources: list[IPv4Network] = Field(default_factory=list)
    exempt_destinations: list[IPv4Network] = Field(default_factory=list)
    cache_mem_mb: int = Field(default=64, ge=16, le=4096)
    # Proxied connections leave from the gateway itself, so PBR marks are re-applied by Squid
    # (tcp_outgoing_mark) for PBR rules that select clients by source network or MAC only.
    apply_pbr_marks: bool = True

    @model_validator(mode="after")
    def _distinct_ports(self) -> ProxySettings:
        if len({self.explicit_port, self.http_intercept_port, self.https_intercept_port}) != 3:
            raise ValueError("proxy ports must be distinct")
        return self


class LocalRecord(_Model):
    name: Domain
    address: IPv4Address


class DnsSettings(_Model):
    """Internal resolver (Unbound) on the gateway: domain blocking, anti-bypass, query log."""

    enabled: bool = False
    upstream: list[IPv4Address] = Field(default_factory=list)  # empty = full recursion from the root
    redirect_lan_dns: bool = True  # LAN queries to any DNS server are answered by the gateway
    block_doh: bool = True  # NXDOMAIN for DoH endpoints + Firefox canary domain
    log_queries: bool = True
    blocked_domain_lists: list[Slug] = Field(default_factory=list)
    blocked_applications: list[Slug] = Field(default_factory=list)
    blocked_domains: list[Domain] = Field(default_factory=list)
    local_records: list[LocalRecord] = Field(default_factory=list)


class DhcpScope(_Model):
    """Dynamic range served on one LAN. The router option is always the LAN gateway."""

    lan: Slug
    start: IPv4Address
    end: IPv4Address
    lease_hours: int = Field(default=12, ge=1, le=720)
    dns: list[IPv4Address] = Field(default_factory=list, max_length=4)  # empty = the gateway if DNS is enabled


class DhcpSettings(_Model):
    """DHCP server for the LANs (dnsmasq). Devices with a reserved IP always receive it."""

    enabled: bool = False
    scopes: list[DhcpScope] = Field(default_factory=list)


class MonitoringSettings(_Model):
    """Resource thresholds and sampling (spec §59). Evaluated by the agent, so alerts keep working
    when the dashboard is down."""

    sample_interval_s: int = Field(default=5, ge=2, le=60)
    conntrack_interval_s: int = Field(default=15, ge=5, le=300)
    cpu_pct: float = Field(default=90, gt=0, le=100)
    memory_pct: float = Field(default=90, gt=0, le=100)
    disk_pct: float = Field(default=90, gt=0, le=100)
    temperature_c: float = Field(default=80, gt=0, le=150)
    conntrack_pct: float = Field(default=85, gt=0, le=100)
    device_online_minutes: int = Field(default=5, ge=1, le=120)
    alert_cooldown_s: int = Field(default=900, ge=60, le=86400)


# ---------------------------------------------------------------------------- phase 4: IDS/IPS, response


class IdsMode(StrEnum):
    OFF = "off"
    IDS = "ids"  # passive copy of traffic (AF_PACKET): detect, log, alert, respond
    IPS = "ips"  # inline (NFQUEUE): Suricata decides accept/drop for every forwarded packet


class ResponseAction(StrEnum):
    LOG = "log"
    ALERT = "alert"  # high-visibility event (dashboard; notification channels in phase 7)
    BLOCK_REMOTE = "block_remote"  # temporarily block the external IP of the alert
    ISOLATE_DEVICE = "isolate_device"  # temporarily quarantine the internal device of the alert
    ADD_IOC = "add_ioc"  # register the file hash / remote IP as runtime IOCs (spec §62 "BLOCK IOC")


class Severity4(StrEnum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"


class ResponsePolicy(_Model):
    """Automatic response (spec §29, §62): applies to events with severity >= min_severity whose type
    starts with one of event_types (empty = any type). Every matching policy contributes actions."""

    min_severity: Severity4
    actions: list[ResponseAction] = Field(min_length=1)
    ttl_minutes: int = Field(default=60, ge=1, le=10080)
    event_types: list[Annotated[str, StringConstraints(pattern=r"^[a-z_]+(\.[a-z_]+)*\.?$")]] = Field(default_factory=list)
    name: Annotated[str, StringConstraints(max_length=80)] = ""  # display only, never rendered into a config


class ResponseMode(StrEnum):
    ENFORCE = "enforce"
    SIMULATE = "simulate"  # record what would have been done, change nothing (safe rollout)


SuricataRule = Annotated[str, StringConstraints(pattern=r"^(alert|drop|reject|pass) [^\n\r]{10,2000}$")]


class SecuritySettings(_Model):
    ids_mode: IdsMode = IdsMode.OFF
    # IPS fail-open: if Suricata is down, packets pass instead of the whole network stopping
    # (spec §4: the data plane must not depend on a single component). False = fail-closed.
    ips_fail_open: bool = True
    ips_queues: int = Field(default=2, ge=1, le=16)
    ids_interfaces: list[IfName] = Field(default_factory=list)  # empty = all LAN/DMZ/WAN interfaces
    home_net: list[IPv4Network] = Field(default_factory=list)  # empty = the LAN networks
    disabled_sids: list[Annotated[int, Field(ge=1)]] = Field(default_factory=list)
    custom_rules: list[SuricataRule] = Field(default_factory=list)
    rule_update_hours: int = Field(default=24, ge=1, le=168)
    rules_max_age_days: int = Field(default=7, ge=1, le=90)
    # Network heuristics computed by the agent from the connection table (spec §30, §61).
    lateral_movement: bool = True
    lateral_max_internal_hosts: int = Field(default=30, ge=5, le=10000)
    port_scan_max_ports: int = Field(default=100, ge=10, le=65535)
    alert_dedup_minutes: int = Field(default=10, ge=1, le=1440)  # anti-spam grouping (spec §40)
    response: list[ResponsePolicy] = Field(
        default_factory=lambda: [
            ResponsePolicy(min_severity=Severity4.HIGH, actions=[ResponseAction.ALERT]),
        ]
    )
    # Never isolated/blocked automatically (servers, the administrators' own machines).
    response_exempt: list[IPv4Network] = Field(default_factory=list)
    response_mode: ResponseMode = ResponseMode.ENFORCE


# ---------------------------------------------------------------------------- phase 5: antivirus, ransomware


class AntivirusSettings(_Model):
    """Antivirus and Secure File Gateway (spec §21-§26, §34, §37)."""

    enabled: bool = False
    clamd_socket: str = Field(default="/run/clamav/clamd.ctl", pattern=r"^(/[A-Za-z0-9_./-]+|tcp://[A-Za-z0-9.-]+:\d{1,5})$")
    scan_web_downloads: bool = True  # ICAP RESPMOD from Squid (needs proxy enabled)
    scan_lan_files: bool = True  # files Suricata extracts from clear-text HTTP/SMB between hosts
    fail_open: bool = True  # scanner unavailable/error -> deliver (True) or block (False)
    max_scan_mb: int = Field(default=50, ge=1, le=1024)
    reuse_verdict_hours: int = Field(default=24, ge=0, le=720)
    block_executables: bool = False
    block_scripts: bool = False
    block_macros: bool = True
    block_double_extension: bool = True
    block_active_pdf: bool = False
    block_encrypted_archives: bool = False
    quarantine_retention_days: int = Field(default=30, ge=1, le=365)
    signature_max_age_days: int = Field(default=3, ge=1, le=60)
    # Optional TLS inspection (spec §34): Squid decrypts HTTPS with a local CA that must be
    # distributed to the clients. Excluded domains are never decrypted (banking, health, pinned apps).
    tls_inspection: bool = False
    tls_excluded_domains: list[Domain] = Field(default_factory=lambda: [
        "whatsapp.net", "whatsapp.com", "signal.org", "apple.com", "icloud.com", "microsoft.com",
        "windowsupdate.com", "update.microsoft.com", "googleapis.com", "gstatic.com",
    ])
    tls_excluded_lists: list[Slug] = Field(default_factory=list)


class RansomwareSettings(_Model):
    """Network-observable ransomware indicators on SMB traffic crossing the gateway (spec §28, §31).
    Host indicators (processes, registry, shadow copies) need an endpoint agent and are not covered."""

    enabled: bool = True
    window_s: int = Field(default=60, ge=10, le=3600)
    max_renames: int = Field(default=30, ge=3, le=100000)
    max_writes: int = Field(default=500, ge=10, le=1000000)
    max_new_extensions: int = Field(default=3, ge=1, le=100)
    suspicious_extensions: list[Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,16}$")]] = Field(default_factory=lambda: [
        "locked", "encrypted", "crypt", "crypted", "enc", "lock", "wncry", "wnry", "ryk", "lockbit", "conti", "akira", "cry",
    ])
    ransom_note_patterns: list[Annotated[str, StringConstraints(max_length=64)]] = Field(default_factory=lambda: [
        "readme_decrypt", "how_to_decrypt", "decrypt_instructions", "restore_files", "how_to_recover", "_readme.txt",
        "!!!read", "recover-files", "readme-warning",
    ])


# ---------------------------------------------------------------------------- phase 6: IOC, sandbox


class IocType(StrEnum):
    IP = "ip"  # address or CIDR
    DOMAIN = "domain"  # covers subdomains
    URL = "url"
    SHA256 = "sha256"
    SHA1 = "sha1"
    MD5 = "md5"  # auxiliary identifier only (spec §25)
    CERTIFICATE = "certificate"  # TLS certificate SHA-1 fingerprint
    FILENAME = "filename"


class IocAction(StrEnum):
    BLOCK = "block"  # enforce everywhere the type can be enforced, and alert
    ALERT = "alert"  # detect and alert, do not block
    MONITOR = "monitor"  # investigate: record matches with low severity


_HEX = {IocType.SHA256: 64, IocType.SHA1: 40, IocType.MD5: 32}
_URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[^\s\"'<>\\]*)?$", re.IGNORECASE)
_FILENAME_RE = re.compile(r"^[^/\\\x00-\x1f\"]{1,255}$")


def normalize_ioc(type_: IocType, value: str) -> str:
    v = value.strip()
    if type_ == IocType.IP:
        return str(IPv4Network(v, strict=False)).removesuffix("/32")
    if type_ == IocType.DOMAIN:
        return normalize_domain(v)
    if type_ == IocType.URL:
        if not _URL_RE.match(v) or len(v) > 2000:
            raise ValueError(f"invalid URL: {value!r}")
        scheme, rest = v.split("://", 1)
        host, _, path = rest.partition("/")
        return f"{scheme.lower()}://{host.lower()}/{path}"
    if type_ in _HEX:
        h = v.lower()
        if len(h) != _HEX[type_] or any(c not in "0123456789abcdef" for c in h):
            raise ValueError(f"invalid {type_.value}: {value!r}")
        return h
    if type_ == IocType.CERTIFICATE:
        h = v.lower().replace(":", "").replace(" ", "")
        if len(h) != 40 or any(c not in "0123456789abcdef" for c in h):
            raise ValueError("certificate IOC must be a SHA-1 fingerprint")
        return ":".join(h[i : i + 2] for i in range(0, 40, 2))  # Suricata tls.cert_fingerprint format
    if type_ == IocType.FILENAME:
        if not _FILENAME_RE.match(v):
            raise ValueError(f"invalid file name: {value!r}")
        return v.lower()
    raise ValueError(f"unknown IOC type {type_}")


class Ioc(_Model):
    """Indicator of compromise (spec §63)."""

    id: int = Field(ge=1)
    type: IocType
    value: str
    action: IocAction = IocAction.BLOCK
    severity: Severity4 = Severity4.HIGH
    description: Description = ""
    source: Annotated[str, StringConstraints(max_length=64)] = "manual"
    expires_at: datetime | None = None
    enabled: bool = True

    @model_validator(mode="after")
    def _normalize(self) -> Ioc:
        object.__setattr__(self, "value", normalize_ioc(self.type, self.value))
        return self

    def active(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        exp = self.expires_at
        if exp is not None and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return self.enabled and (exp is None or exp > now)


class SandboxProvider(StrEnum):
    CAPE = "cape"  # CAPEv2 REST API (apiv2)


class SandboxSettings(_Model):
    """Optional external sandbox (spec §27). Files are never executed on the gateway: they are sent
    to a separate, isolated analysis host. The API token lives in the agent's environment file
    (/etc/fwpro/sandbox.token), never in the versioned configuration."""

    enabled: bool = False
    provider: SandboxProvider = SandboxProvider.CAPE
    url: Annotated[str, StringConstraints(pattern=r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?$")] = "https://sandbox.local"
    verify_tls: bool = True
    submit_suspicious: bool = True  # every SUSPICIOUS file goes to the sandbox
    submit_executables: bool = False  # also executables the engines found clean
    max_file_mb: int = Field(default=32, ge=1, le=512)
    analysis_timeout_minutes: int = Field(default=15, ge=2, le=180)
    malicious_score: float = Field(default=6.0, ge=0, le=10)  # CAPE malscore 0-10
    auto_release_clean: bool = False  # clean verdict releases the quarantined file automatically


class HaNode(StrEnum):
    PRIMARY = "primary"
    SECONDARY = "secondary"


class HaLanAddress(_Model):
    """Each node's own address on a LAN. In HA the LAN gateway becomes a virtual IP (VRRP) held by
    the active node; the node addresses carry the VRRP adverts between the two firewalls."""

    lan: Slug
    primary: IPv4Address
    secondary: IPv4Address


class HaWanVip(_Model):
    """Virtual public IP for a WAN with a static block shared by both nodes (both connected to the
    same modem/switch). WANs with DHCP or PPPoE cannot move between nodes: see docs §20."""

    wan_id: int = Field(ge=1)
    vip: IPv4Interface
    primary: IPv4Interface
    secondary: IPv4Interface


class HaSettings(_Model):
    """Active/passive pair (spec §57). The same DesiredState is applied to both nodes; each agent
    knows which node it is from FWPRO_HA_NODE and renders its own addresses and VRRP priority."""

    enabled: bool = False
    sync_interface: IfName | None = None  # dedicated cable/VLAN between the nodes
    primary_sync: IPv4Interface | None = None  # e.g. 10.255.255.1/30
    secondary_sync: IPv4Interface | None = None
    vrid: int = Field(default=51, ge=1, le=200)  # first VRRP router id; one per LAN/WAN VIP
    advert_interval_s: int = Field(default=1, ge=1, le=10)
    preempt_delay_s: int = Field(default=60, ge=0, le=3600)  # the primary takes over again after this
    lan_addresses: list[HaLanAddress] = Field(default_factory=list)
    wan_vips: list[HaWanVip] = Field(default_factory=list)
    conntrack_sync: bool = True  # established sessions survive a failover (conntrackd FTFW)

    def node_ip(self, lan: str, node: HaNode) -> IPv4Address | None:
        a = next((x for x in self.lan_addresses if x.lan == lan), None)
        return None if a is None else (a.primary if node == HaNode.PRIMARY else a.secondary)

    def sync_ip(self, node: HaNode) -> IPv4Interface | None:
        return self.primary_sync if node == HaNode.PRIMARY else self.secondary_sync


SCHEMA_VERSION = 8


class DesiredState(_Model):
    schema_version: int = SCHEMA_VERSION
    version: int = Field(default=0, ge=0)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    interfaces: list[Interface] = Field(default_factory=list)
    lans: list[Lan] = Field(default_factory=list)
    wans: list[Wan] = Field(default_factory=list)
    multiwan: MultiWanPolicy = Field(default_factory=MultiWanPolicy)
    static_routes: list[StaticRoute] = Field(default_factory=list)
    pbr_rules: list[PbrRule] = Field(default_factory=list)
    nat_rules: list[NatRule] = Field(default_factory=list)
    firewall_rules: list[FirewallRule] = Field(default_factory=list)
    devices: list[Device] = Field(default_factory=list)
    firewall: FirewallSettings
    # phase 2
    vlans: list[Vlan] = Field(default_factory=list)
    address_groups: list[AddressGroup] = Field(default_factory=list)
    schedules: list[Schedule] = Field(default_factory=list)
    domain_lists: list[DomainList] = Field(default_factory=list)
    applications: list[Application] = Field(default_factory=list)
    proxy_rules: list[ProxyRule] = Field(default_factory=list)
    proxy: ProxySettings = Field(default_factory=ProxySettings)
    dns: DnsSettings = Field(default_factory=DnsSettings)
    dhcp: DhcpSettings = Field(default_factory=DhcpSettings)
    # phase 3
    monitoring: MonitoringSettings = Field(default_factory=MonitoringSettings)
    # phase 4
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    # phase 5
    antivirus: AntivirusSettings = Field(default_factory=AntivirusSettings)
    ransomware: RansomwareSettings = Field(default_factory=RansomwareSettings)
    # phase 6
    iocs: list[Ioc] = Field(default_factory=list)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    # phase 8
    ha: HaSettings = Field(default_factory=HaSettings)

    def active_iocs(self, now: datetime | None = None) -> list[Ioc]:
        return [i for i in self.iocs if i.active(now)]

    def group(self, name: str) -> AddressGroup | None:
        return next((g for g in self.address_groups if g.name == name), None)

    def schedule(self, name: str) -> Schedule | None:
        return next((s for s in self.schedules if s.name == name), None)

    def domain_list(self, name: str) -> DomainList | None:
        return next((d for d in self.domain_lists if d.name == name), None)

    def application(self, name: str) -> Application | None:
        return next((a for a in self.applications if a.name == name), None)

    def group_addresses(self, name: str) -> list[str]:
        """Networks of a group plus the reserved IPs of its devices, as nft/squid elements."""
        g = self.group(name)
        if g is None:
            return []
        ips = {d.mac: d.ip for d in self.devices if d.ip is not None}
        nets = list(dict.fromkeys([*g.networks, *(IPv4Network(ips[m]) for m in g.device_macs if m in ips)]))
        # nftables rejects a set where one element contains another (a device inside a listed network).
        return [str(n) for n in nets if not any(n != other and n.subnet_of(other) for other in nets)]

    def content_hash(self) -> str:
        """sha256 of the configuration content, ignoring version and timestamp.

        Two states with identical configuration produce the same hash, which lets the agent skip
        no-op applies and lets the dashboard detect drift.
        """
        payload = self.model_dump(mode="json", exclude={"version", "generated_at"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    def interface(self, name: str) -> Interface | None:
        return next((i for i in self.interfaces if i.name == name), None)

    def wan(self, wan_id: int) -> Wan | None:
        return next((w for w in self.wans if w.id == wan_id), None)

    def interfaces_with_role(self, *roles: InterfaceRole) -> list[Interface]:
        return [i for i in self.interfaces if i.role in roles]

"""Compile a DesiredState into a single atomic nftables transaction.

The output replaces only `table inet fwpro`; tables owned by other software (Docker, fail2ban)
are never touched. Loading the text with `nft -f` is atomic: either the whole table is replaced
or the kernel keeps the previous one.

Evaluation order in the forward chain (first match wins):

    established/related -> invalid -> blocked -> quarantined -> unknown devices (deny by default)
    -> DNS enforcement -> DNAT'd inbound -> administrator rules -> zone defaults -> log + drop

Management access to the gateway is accepted in the input chain *before* administrator rules,
so no rule set can lock the administrator out.

This module is pure: no I/O, deterministic output, unit-testable on any OS.
"""

from __future__ import annotations

from collections.abc import Iterable
from ipaddress import IPv4Address, IPv4Network

from fwpro.applications.catalog import DOH_RESOLVER_IPS
from fwpro.ioc import enforce as ioc_enforce
from fwpro.ha.render import nft_input_rules as ha_input_rules
from fwpro.multiwan.policy import EffectiveWans, WanRuntime, effective_wans
from fwpro.state.models import (
    Action,
    BalanceBy,
    Chain,
    DesiredState,
    DeviceBinding,
    DeviceStatus,
    FirewallRule,
    IdsMode,
    InterfaceRole,
    NatRule,
    NatType,
    PbrRule,
    Protocol,
    Schedule,
)

TABLE = "fwpro"
TABLE_FAMILY = "inet"
ACCT_UP = "acct_up"
ACCT_DOWN = "acct_down"
DYN_QUARANTINE = "dyn_quarantine"
DYN_BLOCK = "dyn_block"
IOC_BLOCK = "ioc_block"
HOST_PANEL_PORTS = (3001,)  # ntopng, on the host network: allowed like the management ports, nowhere else
PANEL_PORTS = (80, 3000)  # published by the web container besides the management ports
LOG_LIMIT = "limit rate 10/minute burst 20 packets"


def _q(name: str) -> str:
    return f'"{name}"'


def _set(items: Iterable[str]) -> str | None:
    items = list(dict.fromkeys(items))
    if not items:
        return None
    if len(items) == 1:
        return items[0]
    return "{ " + ", ".join(items) + " }"


def _iif(names: Iterable[str]) -> str | None:
    s = _set(_q(n) for n in names)
    return f"iifname {s}" if s else None


def _oif(names: Iterable[str]) -> str | None:
    s = _set(_q(n) for n in names)
    return f"oifname {s}" if s else None


def _net(n: IPv4Network | IPv4Address) -> str:
    if isinstance(n, IPv4Network) and n.prefixlen == 32:
        return str(n.network_address)
    return str(n)


def _join(*parts: str | None) -> str:
    return " ".join(p for p in parts if p)


def _l4(protocol: Protocol, dst_ports: list[str]) -> str | None:
    if protocol == Protocol.ANY:
        return None
    if protocol == Protocol.ICMP:
        return "ip protocol icmp"
    if dst_ports:
        return f"{protocol.value} dport {_set(dst_ports)}"
    return f"meta l4proto {protocol.value}"


def ident(prefix: str, name: str) -> str:
    """nftables identifiers cannot contain '-'; validation guarantees the mapping stays unique."""
    return f"{prefix}_{name.replace('-', '_')}"


def _schedule(sched: Schedule | None) -> str | None:
    """Time match. nft converts local time to UTC when the ruleset is loaded, so the agent
    re-applies when the UTC offset changes (DST)."""
    if sched is None:
        return None
    days = _set(f'"{d.value}"' for d in sched.days)
    return f'meta day {days} meta hour "{sched.start}"-"{sched.end}"'


def _comment(kind: str, rule_id: int, text: str) -> str:
    label = f"{kind}:{rule_id}" + (f" {text}" if text else "")
    return f'comment "{label}"'


class _Writer:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self._depth = 0

    def line(self, text: str = "") -> None:
        self.lines.append(("\t" * self._depth + text) if text else "")

    def open(self, header: str) -> None:
        self.line(header + " {")
        self._depth += 1

    def close(self) -> None:
        self._depth -= 1
        self.line("}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


class NftCompiler:
    def __init__(self, state: DesiredState, runtime: WanRuntime | None = None) -> None:
        self.s = state
        self.fw = state.firewall
        self.rt = runtime or WanRuntime.all_healthy(state)
        self.eff: EffectiveWans = effective_wans(state, self.rt)
        self.lan_ifaces = [i.name for i in state.interfaces_with_role(InterfaceRole.LAN)]
        self.wan_ifaces = [w.interface for w in state.wans if w.enabled]
        self.internal_ifaces = [
            i.name for i in state.interfaces_with_role(InterfaceRole.LAN, InterfaceRole.DMZ, InterfaceRole.MGMT)
        ]
        self.use_mac = self.fw.device_binding in (DeviceBinding.IP_MAC, DeviceBinding.MAC)
        self.ha_wan_vips = {v.wan_id: v.vip.ip for v in state.ha.wan_vips} if state.ha.enabled else {}

    # ------------------------------------------------------------------ public
    def compile(self) -> str:
        w = _Writer()
        w.line(f"# Generated by fwpro - config version {self.s.version} - sha256 {self.s.content_hash()}")
        w.line("# Do not edit: changes are overwritten on the next apply.")
        # add+delete makes the transaction idempotent whether or not the table exists.
        w.line(f"add table {TABLE_FAMILY} {TABLE}")
        w.line(f"delete table {TABLE_FAMILY} {TABLE}")
        w.open(f"table {TABLE_FAMILY} {TABLE}")
        # Read back after apply to verify the kernel holds exactly this configuration.
        w.line(f'comment "{table_comment(self.s)}"')
        self._sets(w)
        self._accounting(w)
        self._mangle(w)
        self._nat(w)
        self._input(w)
        self._forward(w)
        self._output(w)
        self._ips(w)
        self._quarantine(w)
        self._user_chains(w)
        w.close()
        return w.text()

    # ------------------------------------------------------------------ sets
    def _devices(self, status: DeviceStatus):
        return [d for d in self.s.devices if d.status == status]

    def _emit_set(self, w: _Writer, name: str, type_: str, elements: list[str], interval: bool = False) -> None:
        w.open(f"set {name}")
        w.line(f"type {type_}")
        if interval:
            w.line("flags interval")
        if elements:
            w.line("elements = { " + ", ".join(dict.fromkeys(elements)) + " }")
        w.close()

    def _sets(self, w: _Writer) -> None:
        authorized = self._devices(DeviceStatus.AUTHORIZED)
        binding = self.fw.device_binding
        self._emit_set(
            w,
            "authorized_ipmac",
            "ipv4_addr . ether_addr",
            [f"{d.ip} . {d.mac}" for d in authorized if d.ip] if binding == DeviceBinding.IP_MAC else [],
        )
        self._emit_set(w, "authorized_mac", "ether_addr", [d.mac for d in authorized] if binding == DeviceBinding.MAC else [])
        self._emit_set(
            w, "authorized_ip", "ipv4_addr", [str(d.ip) for d in authorized if d.ip] if binding == DeviceBinding.IP else []
        )
        for status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED):
            devices = self._devices(status)
            self._emit_set(w, f"{status.value}_mac", "ether_addr", [d.mac for d in devices] if self.use_mac else [])
            self._emit_set(
                w, f"{status.value}_ip", "ipv4_addr", [str(d.ip) for d in devices if d.ip] if not self.use_mac else []
            )
        # phase 2: ACL objects and anti-bypass
        for group in self.s.address_groups:
            members = [a.removesuffix("/32") for a in self.s.group_addresses(group.name)]
            self._emit_set(w, ident("grp", group.name), "ipv4_addr", members, interval=True)
        for app in self.s.applications:
            if app.networks:
                self._emit_set(w, ident("app", app.name), "ipv4_addr", [_net(n) for n in app.networks], interval=True)
        self._emit_set(w, "doh_resolvers", "ipv4_addr", list(DOH_RESOLVER_IPS))
        # Dynamic sets managed at runtime by the agent (automatic response, isolate button) and by
        # QUARANTINE rules. Their content survives table reloads: the agent re-adds it after each load.
        # IOC addresses (spec §63): configured indicators with their own expiry (kernel timeout).
        w.open(f"set {IOC_BLOCK}")
        w.line("type ipv4_addr")
        w.line("flags interval,timeout")
        elems = [v if t is None else f"{v} timeout {t}s" for v, t in ioc_enforce.block_ips(self.s)]
        if elems:
            w.line("elements = { " + ", ".join(elems) + " }")
        w.close()
        for name in (DYN_QUARANTINE, DYN_BLOCK):
            w.open(f"set {name}")
            w.line("type ipv4_addr")
            w.line("size 65535")
            w.line("flags dynamic,timeout")
            w.line("timeout 1h")
            w.close()
        no_intercept = [_net(lan.network) for lan in self.s.lans]
        no_intercept += [f"{w_.address.ip}" for w_ in self.s.wans if w_.address]
        no_intercept += [_net(n) for n in self.s.proxy.exempt_destinations]
        self._emit_set(w, "no_intercept_dst", "ipv4_addr", no_intercept, interval=True)
        self._emit_set(w, "no_intercept_src", "ipv4_addr", [_net(n) for n in self.s.proxy.exempt_sources], interval=True)
        self._emit_set(w, "mgmt_nets", "ipv4_addr", [_net(n) for n in self.fw.management_cidrs], interval=True)
        self._emit_set(w, "quarantine_allowed", "ipv4_addr", [_net(n) for n in self.fw.quarantine_allowed], interval=True)
        self._emit_set(w, "internal_dns", "ipv4_addr", [str(a) for a in self.fw.internal_dns_servers])

    # ------------------------------------------------------------------ per-device accounting
    def _accounting(self, w: _Writer) -> None:
        """Per-device byte counters (spec §18, §19) at the LAN boundary.

        Counting where packets enter from / leave to an internal interface covers forwarded,
        proxied and DNS traffic alike. Upload is keyed by source IP, download by destination IP
        (on the LAN side neither is ever NATed). Elements expire after an hour idle; counters
        restart whenever the table is reloaded, which the agent treats as a counter reset.
        """
        for name in (ACCT_UP, ACCT_DOWN):
            w.open(f"set {name}")
            w.line("type ipv4_addr")
            w.line("size 65535")
            w.line("flags dynamic,timeout")
            w.line("timeout 1h")
            w.line("counter")
            w.close()
        internal = self.internal_ifaces
        w.open("chain acct_prerouting")
        w.line("type filter hook prerouting priority -140; policy accept;")
        if internal:
            w.line(f"{_iif(internal)} meta nfproto ipv4 update @{ACCT_UP} {{ ip saddr }}")
        w.close()
        w.open("chain acct_postrouting")
        w.line("type filter hook postrouting priority 0; policy accept;")
        if internal:
            w.line(f"{_oif(internal)} meta nfproto ipv4 update @{ACCT_DOWN} {{ ip daddr }}")
        w.close()

    # ------------------------------------------------------------------ mangle / multi-WAN
    def _policy_mark_stmt(self) -> str | None:
        balanced = self.eff.balanced
        if not balanced:
            return None
        if len(balanced) == 1:
            return f"meta mark set {balanced[0].fwmark:#x}"
        total = sum(w.weight for w in balanced)
        entries, start = [], 0
        for wan in balanced:
            end = start + wan.weight - 1
            key = str(start) if start == end else f"{start}-{end}"
            entries.append(f"{key} : {wan.fwmark:#x}")
            start = end + 1
        selector = (
            f"numgen random mod {total}"
            if self.s.multiwan.balance_by == BalanceBy.CONNECTION
            else f"jhash ip saddr mod {total}"
        )
        return f"meta mark set {selector} map {{ {', '.join(entries)} }}"

    def _pbr_line(self, rule: PbrRule) -> str | None:
        wan = self.s.wan(rule.wan_id)
        match = _join(
            _iif([rule.in_interface]) if rule.in_interface else None,
            f"ip saddr {_net(rule.src)}" if rule.src else None,
            f"ip daddr {_net(rule.dst)}" if rule.dst else None,
            f"ether saddr {rule.src_mac}" if rule.src_mac else None,
            _l4(rule.protocol, rule.dst_ports),
        )
        comment = _comment("pbr", rule.id, rule.comment)
        if wan is not None and wan.enabled and wan.id in self.eff.usable_ids:
            return _join(match, f"meta mark set {wan.fwmark:#x} ct mark set meta mark counter accept", comment)
        if rule.fallback:
            return None  # fall through to the default policy, which only contains usable WANs
        return _join(match, "counter drop", comment)

    def _mangle(self, w: _Writer) -> None:
        w.open("chain mangle_prerouting")
        w.line("type filter hook prerouting priority mangle; policy accept;")
        w.line("meta nfproto != ipv4 return")
        # Inbound connections stay on the WAN they arrived on (symmetric routing for DNAT).
        for wan in self.s.wans:
            if wan.enabled:
                w.line(f"iifname {_q(wan.interface)} ct state new ct mark set {wan.fwmark:#x}")
        if self.internal_ifaces:
            w.line(f"{_iif(self.internal_ifaces)} jump lan_mark")
        w.close()

        w.open("chain lan_mark")
        w.line("ct mark != 0 meta mark set ct mark return")
        for rule in sorted(self.s.pbr_rules, key=lambda r: (r.order, r.id)):
            if rule.enabled and (line := self._pbr_line(rule)):
                w.line(line)
        if (policy := self._policy_mark_stmt()) is not None:
            w.line(f"ct state new {policy} ct mark set meta mark")
        w.close()

        # Locally generated replies (e.g. VPN terminating on WAN2) follow their connection's WAN.
        w.open("chain mangle_output")
        w.line("type route hook output priority mangle; policy accept;")
        w.line("meta nfproto ipv4 ct mark != 0 meta mark set ct mark")
        w.close()

    # ------------------------------------------------------------------ NAT
    def _nat_match(self, rule: NatRule) -> str:
        return _join(
            f"ip saddr {_net(rule.src)}" if rule.src else None,
            f"ip daddr {_net(rule.dst)}" if rule.dst else None,
            f"ether saddr {rule.src_mac}" if rule.src_mac else None,
            _l4(rule.protocol, rule.dst_ports),
        )

    def _nat(self, w: _Writer) -> None:
        rules = [r for r in self.s.nat_rules if r.enabled and (wan := self.s.wan(r.wan_id)) and wan.enabled]
        pre: list[str] = []
        post: list[str] = []
        for r in sorted(rules, key=lambda r: r.id):
            wan = self.s.wan(r.wan_id)
            assert wan is not None
            iif, oif = _iif([wan.interface]), _oif([wan.interface])
            comment = _comment("nat", r.id, r.comment)
            target = f"{r.to_address}:{r.to_port}" if r.to_port else str(r.to_address)
            match r.type:
                case NatType.MASQUERADE:
                    vip = self.ha_wan_vips.get(wan.id)
                    # HA: translate to the shared virtual IP, never to the node's own address, so the
                    # sessions replicated by conntrackd keep working on the other node after a failover.
                    action = f"counter snat ip to {vip}" if vip else "counter masquerade"
                    post.append(_join(oif, self._nat_match(r), action, comment))
                case NatType.SNAT:
                    post.append(_join(oif, self._nat_match(r), f"counter snat ip to {r.to_address}", comment))
                case NatType.DNAT:
                    pre.append(_join(iif, self._nat_match(r), f"counter dnat ip to {target}", comment))
                    if r.reflection and wan.address and self.internal_ifaces:
                        reflected = r.model_copy(update={"dst": IPv4Network(f"{wan.address.ip}/32")})
                        pre.append(
                            _join(_iif(self.internal_ifaces), self._nat_match(reflected), f"counter dnat ip to {target}", comment)
                        )
                        port = f"{r.protocol.value} dport {r.to_port}" if r.to_port else _l4(r.protocol, r.dst_ports)
                        post.append(
                            _join(
                                _oif(self.internal_ifaces),
                                f"ip daddr {r.to_address}",
                                port,
                                "ct status dnat counter masquerade",
                                comment,
                            )
                        )
                case NatType.ONE_TO_ONE:
                    assert r.dst is not None
                    pre.append(_join(iif, f"ip daddr {_net(r.dst)}", f"counter dnat ip to {r.to_address}", comment))
                    post.append(_join(oif, f"ip saddr {r.to_address}", f"counter snat ip to {_net(r.dst)}", comment))

        w.open("chain nat_prerouting")
        w.line("type nat hook prerouting priority dstnat; policy accept;")
        for line in pre:  # DNAT and reflection first: they must not be captured by the redirects
            w.line(line)
        for line in self._redirects():
            w.line(line)
        w.close()
        w.open("chain nat_postrouting")
        w.line("type nat hook postrouting priority srcnat; policy accept;")
        # 1:1 SNAT must win over the generic masquerade of the same WAN.
        for line in sorted(post, key=lambda l: "masquerade" in l and "ct status dnat" not in l):
            w.line(line)
        w.close()

    def _authorized_expr(self) -> str | None:
        """Positive match for authorized LAN devices; None when unknown devices are allowed."""
        if not self.fw.deny_unknown_devices:
            return None
        return {
            DeviceBinding.IP_MAC: "ip saddr . ether saddr @authorized_ipmac",
            DeviceBinding.MAC: "ether saddr @authorized_mac",
            DeviceBinding.IP: "ip saddr @authorized_ip",
        }[self.fw.device_binding]

    @property
    def proxy_ports(self) -> list[int]:
        p = self.s.proxy
        return [p.explicit_port, p.http_intercept_port] + ([p.https_intercept_port] if p.https_sni_filter else [])

    def _redirects(self) -> list[str]:
        """DNS and transparent-proxy interception (redirect to services on the gateway).

        Redirected packets are delivered locally and skip the forward chain, so only authorized
        devices are redirected: unknown/blocked/quarantined ones continue to the forward chain and
        are dropped there, instead of browsing through the proxy.
        """
        out: list[str] = []
        internal, lan = _iif(self.internal_ifaces), _iif(self.lan_ifaces)
        if self.s.dns.enabled and self.s.dns.redirect_lan_dns and internal:
            out.append(f'{internal} fib daddr type != local meta l4proto {{ tcp, udp }} th dport 53 counter redirect to :53 comment "dns redirect"')
        p = self.s.proxy
        if p.enabled and lan:
            base = _join(lan, self._authorized_expr(), "fib daddr type != local",
                         "ip saddr != @no_intercept_src ip daddr != @no_intercept_dst")
            if p.transparent_http:
                out.append(f'{base} tcp dport 80 counter redirect to :{p.http_intercept_port} comment "proxy http"')
            if p.https_sni_filter:
                out.append(f'{base} tcp dport 443 counter redirect to :{p.https_intercept_port} comment "proxy https sni"')
        return out

    # ------------------------------------------------------------------ filter
    def _log_drop(self, w: _Writer, prefix: str) -> None:
        if self.fw.log_dropped:
            w.line(f'{LOG_LIMIT} log prefix "fwpro {prefix} drop: " level info')

    def _input(self, w: _Writer) -> None:
        fw = self.fw
        lan = _iif(self.internal_ifaces)
        w.open("chain input")
        w.line("type filter hook input priority filter; policy drop;")
        w.line("ct state established,related accept")
        w.line("ct state invalid drop")
        w.line('iifname "lo" accept')
        w.line(f"ip saddr @mgmt_nets tcp dport {_set(str(p) for p in sorted({*fw.management_ports, *HOST_PANEL_PORTS}))} accept comment \"anti-lockout\"")
        for rule in ha_input_rules(self.s):  # phase 8: VRRP / conntrackd / peer agent, before any block
            w.line(rule)
        w.line(f"ip saddr @{DYN_BLOCK} counter drop")
        w.line(f"ip saddr @{IOC_BLOCK} counter drop")
        w.line("ip saddr @blocked_ip drop")
        if self.use_mac and lan:
            w.line(f"{lan} ether saddr @blocked_mac drop")
        if lan:
            if fw.allow_ping_from_lan:
                w.line(f"{lan} icmp type echo-request accept")
            if fw.allow_lan_dhcp:
                w.line(f"{lan} udp dport 67 accept")
            if fw.allow_lan_dns:
                w.line(f"{lan} meta l4proto {{ tcp, udp }} th dport 53 accept")
            if fw.allow_lan_ntp:
                w.line(f"{lan} udp dport 123 accept")
        lan_only = _iif(self.lan_ifaces)
        if self.s.proxy.enabled and lan_only:
            ports = _set(str(p) for p in self.proxy_ports)
            w.line(f"ip saddr @{DYN_QUARANTINE} tcp dport {ports} drop comment \"isolated: no proxy\"")
            if (auth := self._authorized_expr()) is not None:
                w.line(f"{lan_only} tcp dport {ports} {auth} accept comment \"proxy\"")
            else:
                w.line(f"{lan_only} tcp dport {ports} accept comment \"proxy\"")
        if fw.allow_ping_from_wan and (wan := _iif(self.wan_ifaces)):
            w.line(f"{wan} icmp type echo-request limit rate 5/second accept")
        w.line("icmp type { destination-unreachable, time-exceeded, parameter-problem } accept")
        w.line("jump user_input")
        self._log_drop(w, "input")
        w.close()

    def _forward(self, w: _Writer) -> None:
        fw = self.fw
        lan, wan_out, internal = _iif(self.lan_ifaces), _oif(self.wan_ifaces), _iif(self.internal_ifaces)
        w.open("chain forward")
        w.line("type filter hook forward priority filter; policy drop;")
        # Before accepting established traffic: isolation and blocks must cut sessions already open.
        w.line(f"ip saddr @{DYN_BLOCK} counter drop")
        w.line(f"ip daddr @{DYN_BLOCK} counter drop")
        w.line(f'ip saddr @{IOC_BLOCK} counter drop comment "ioc"')
        w.line(f'ip daddr @{IOC_BLOCK} counter drop comment "ioc"')
        w.line(f"ip saddr @{DYN_QUARANTINE} jump quarantine")
        w.line(f"ip daddr @{DYN_QUARANTINE} ip saddr != @quarantine_allowed counter drop")
        w.line("ct state established,related accept")
        w.line("ct state invalid drop")
        for iface in fw.container_interfaces:
            w.line(f'iifname "{iface}" accept comment "control plane containers"')
        # Docker publishes the panel with its own DNAT, so it never reaches the input chain: without this
        # anyone on the WAN side could open it. Port 80 only redirects to it; 3000 is Grafana.
        ports = _set(str(p) for p in sorted({*PANEL_PORTS, *fw.management_ports}))
        for iface in fw.container_interfaces:
            w.line(f'oifname "{iface}" ct status dnat ip saddr != @mgmt_nets meta l4proto tcp ct original proto-dst {ports} '
                   'counter drop comment "panel: management networks only"')
        if internal:
            if self.use_mac:
                w.line(f"{internal} ether saddr @blocked_mac counter drop")
                w.line(f"{internal} ether saddr @quarantined_mac jump quarantine")
            else:
                w.line(f"{internal} ip saddr @blocked_ip counter drop")
                w.line(f"{internal} ip saddr @quarantined_ip jump quarantine")
        if lan and wan_out and fw.deny_unknown_devices:
            not_authorized = {
                DeviceBinding.IP_MAC: "ip saddr . ether saddr != @authorized_ipmac",
                DeviceBinding.MAC: "ether saddr != @authorized_mac",
                DeviceBinding.IP: "ip saddr != @authorized_ip",
            }[fw.device_binding]
            w.line(f'{lan} {wan_out} {not_authorized} {LOG_LIMIT} log prefix "fwpro unknown device: " level info')
            w.line(f"{lan} {wan_out} {not_authorized} counter drop")
        if fw.enforce_internal_dns and internal and wan_out:
            allowed = " ip daddr != @internal_dns" if fw.internal_dns_servers else ""
            w.line(f"{internal} {wan_out} meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }}{allowed} counter drop")
        if fw.block_doh_resolvers and internal and wan_out:
            w.line(f'{internal} {wan_out} ip daddr @doh_resolvers meta l4proto {{ tcp, udp }} th dport {{ 443, 853 }} counter drop comment "anti-bypass doh"')
        if fw.block_quic and internal and wan_out:
            w.line(f'{internal} {wan_out} udp dport 443 counter drop comment "anti-bypass quic"')
        w.line("ct status dnat accept")
        w.line("jump user_forward")
        if lan and wan_out and fw.authorized_default_internet:
            w.line(f"{lan} {wan_out} accept")
        if fw.inter_lan_forwarding and lan:
            w.line(f"{lan} {_oif(self.lan_ifaces)} accept")
        self._log_drop(w, "forward")
        w.close()

    def _output(self, w: _Writer) -> None:
        w.open("chain output")
        w.line("type filter hook output priority filter; policy accept;")
        w.line("jump user_output")
        w.close()

    def _ips(self, w: _Writer) -> None:
        """Inline IPS: packets accepted by the filter chain are handed to Suricata (NFQUEUE).
        With `bypass`, packets pass if Suricata is not running (fail-open)."""
        sec = self.s.security
        if sec.ids_mode != IdsMode.IPS:
            return
        flags = []
        if sec.ips_fail_open:
            flags.append("bypass")
        if sec.ips_queues > 1:
            flags.append("fanout")
        target = f"0-{sec.ips_queues - 1}" if sec.ips_queues > 1 else "0"
        flag_text = f" flags {','.join(flags)}" if flags else ""
        w.open("chain ips")
        w.line("type filter hook forward priority 10; policy accept;")
        w.line(f"meta nfproto ipv4 counter queue{flag_text} to {target}")
        w.close()

    def _quarantine(self, w: _Writer) -> None:
        w.open("chain quarantine")
        w.line("ip daddr @quarantine_allowed accept")
        w.line(f'{LOG_LIMIT} log prefix "fwpro quarantine: " level warn')
        w.line("counter drop")
        w.close()

    def _destinations(self, r: FirewallRule) -> list[str | None]:
        """One destination selector per nft line. Applications expand to several lines (OR):
        one for their IP ranges and one per port signature."""
        if not r.applications:
            return [_join(f"ip daddr {_net(r.dst)}" if r.dst else None, _l4(r.protocol, r.dst_ports)) or None]
        out: list[str | None] = []
        for name in r.applications:
            app = self.s.application(name)
            if app is None:
                continue
            if app.networks:
                out.append(f"ip daddr @{ident('app', app.name)}")
            out += [_l4(p.protocol, p.ports) for p in app.ports]
        return out

    def _rule_lines(self, r: FirewallRule) -> list[str]:
        verdict = {
            Action.ACCEPT: "accept",
            Action.DROP: "drop",
            Action.REJECT: "reject",
            Action.LOG: None,
            Action.QUARANTINE: f"update @{DYN_QUARANTINE} {{ ip saddr timeout 1h }} drop",
        }[r.action]
        log = None
        if r.log or r.action == Action.LOG:
            log = f'log prefix "fwpro rule {r.id}: " level info'
        source = _join(
            _iif([r.in_interface]) if r.in_interface else None,
            _oif([r.out_interface]) if r.out_interface else None,
            f"ip saddr {_net(r.src)}" if r.src else None,
            f"ip saddr @{ident('grp', r.src_group)}" if r.src_group else None,
            f"ip daddr @{ident('grp', r.dst_group)}" if r.dst_group else None,
            f"ether saddr {r.src_mac}" if r.src_mac else None,
            _schedule(self.s.schedule(r.schedule)) if r.schedule else None,
        )
        return [
            _join(source, dest, "counter", log, verdict, _comment("rule", r.id, r.comment))
            for dest in self._destinations(r)
        ]

    def _user_chains(self, w: _Writer) -> None:
        for chain in Chain:
            w.open(f"chain user_{chain.value}")
            rules = sorted((r for r in self.s.firewall_rules if r.chain == chain and r.enabled), key=lambda r: (r.order, r.id))
            for r in rules:
                for line in self._rule_lines(r):
                    w.line(line)
            w.close()


def table_comment(state: DesiredState) -> str:
    return f"fwpro v{state.version} {state.content_hash()[:16]}"


def compile_nftables(state: DesiredState, runtime: WanRuntime | None = None) -> str:
    return NftCompiler(state, runtime).compile()

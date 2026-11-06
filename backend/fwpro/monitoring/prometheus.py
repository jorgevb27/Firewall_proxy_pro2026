"""Prometheus text exposition of the live overview (spec §46, §52). Long-term metrics storage is
Prometheus' job; the API only exposes the current values."""

from __future__ import annotations


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_prometheus(overview: dict, now: float, devices: list[dict] | None = None) -> str:
    """`devices` = live per-device counters from the agent; exported as counters so reports can
    compute the volume of any period with increase() (spec §58 'por equipo')."""
    lines: list[str] = []

    def metric(name: str, help_: str, type_: str, samples: list[tuple[dict, float | None]]) -> None:
        samples = [(l, v) for l, v in samples if v is not None]
        if not samples:
            return
        lines.append(f"# HELP {name} {help_}")
        lines.append(f"# TYPE {name} {type_}")
        for labels, value in samples:
            lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels.items())
            lines.append(f"{name}{{{lab}}} {value}" if lab else f"{name} {value}")

    live = overview.get("live", {})
    metric("fwpro_live_available", "1 when the agent answered recently", "gauge", [({}, 1 if live.get("available") else 0)])
    wans = overview.get("wans", [])
    metric("fwpro_wan_up", "WAN health (1 up/unknown, 0 down)", "gauge",
           [({"wan": w["name"]}, 0 if w.get("state") == "down" else 1) for w in wans])
    metric("fwpro_wan_active", "1 for the WAN carrying failover traffic", "gauge",
           [({"wan": w["name"]}, 1 if w.get("active") else 0) for w in wans])
    metric("fwpro_wan_latency_ms", "Last probe latency", "gauge", [({"wan": w["name"]}, w.get("latency_ms")) for w in wans])
    metric("fwpro_wan_loss_percent", "Last probe packet loss", "gauge", [({"wan": w["name"]}, w.get("loss_pct")) for w in wans])
    metric("fwpro_wan_download_bps", "WAN receive rate", "gauge", [({"wan": w["name"]}, w.get("download_bps")) for w in wans])
    metric("fwpro_wan_upload_bps", "WAN transmit rate", "gauge", [({"wan": w["name"]}, w.get("upload_bps")) for w in wans])
    metric("fwpro_wan_receive_bytes_total", "Bytes received on the WAN interface", "counter",
           [({"wan": w["name"]}, w.get("rx_bytes")) for w in wans])
    metric("fwpro_wan_transmit_bytes_total", "Bytes sent on the WAN interface", "counter",
           [({"wan": w["name"]}, w.get("tx_bytes")) for w in wans])
    metric("fwpro_device_bytes_total", "Bytes per LAN device (nftables accounting; resets when idle > 1 h)", "counter",
           [({"ip": d["ip"], "direction": direction}, d.get(f"{direction}_bytes"))
            for d in (devices or []) if d.get("ip") for direction in ("down", "up")])
    metric("fwpro_devices", "Devices by state", "gauge",
           [({"state": k}, v) for k, v in overview.get("devices", {}).items() if k != "total"])
    sysm = overview.get("system") or {}
    for key, name, help_ in (
        ("cpu_pct", "fwpro_cpu_percent", "Gateway CPU usage"),
        ("memory_pct", "fwpro_memory_percent", "Gateway memory usage"),
        ("disk_pct", "fwpro_disk_percent", "Gateway disk usage"),
        ("temperature_c", "fwpro_temperature_celsius", "Highest thermal zone"),
        ("conntrack_count", "fwpro_conntrack_entries", "Connection tracking entries"),
    ):
        metric(name, help_, "gauge", [({}, sysm.get(key))])
    traffic = overview.get("traffic") or {}
    metric("fwpro_lan_download_bps", "Aggregate download of LAN devices", "gauge", [({}, traffic.get("download_bps"))])
    metric("fwpro_lan_upload_bps", "Aggregate upload of LAN devices", "gauge", [({}, traffic.get("upload_bps"))])
    metric("fwpro_service_up", "Managed service state", "gauge",
           [({"service": k}, 1 if v else 0) for k, v in (overview.get("services") or {}).items()])
    sec = overview.get("security", {})
    metric("fwpro_events_24h", "Events in the last 24 h by severity", "gauge",
           [({"severity": s}, sec.get(s)) for s in ("critical", "high", "warning")])
    lines.append(f"# generated {now:.0f}")
    return "\n".join(lines) + "\n"

"""History sources for reports besides PostgreSQL (spec §46): Prometheus keeps traffic counters and
WAN health, Loki keeps the navigation records. Both are optional; when one is not configured or
does not answer, the sections that need it say so instead of showing invented numbers."""

from __future__ import annotations

import httpx


class SourceUnavailable(Exception):
    pass


def _range(seconds: float) -> str:
    return f"{max(1, int(seconds))}s"


class _Instant:
    name = ""

    def __init__(self, url: str, timeout: float = 20.0, transport: httpx.BaseTransport | None = None) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.transport = transport

    def _get(self, path: str, params: dict) -> list[dict]:
        if not self.url:
            raise SourceUnavailable(f"{self.name} no configurado (FWPRO_{self.name.upper()}_URL)")
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport) as c:
                r = c.get(self.url + path, params=params)
        except httpx.HTTPError as exc:
            raise SourceUnavailable(f"{self.name} no responde: {exc}") from None
        if r.status_code != 200:
            raise SourceUnavailable(f"{self.name} HTTP {r.status_code}: {r.text[:200]}")
        data = r.json()
        if data.get("status") != "success":
            raise SourceUnavailable(f"{self.name}: {data.get('error', 'respuesta no válida')}")
        return data["data"]["result"]

    @staticmethod
    def vector(result: list[dict]) -> list[tuple[dict, float]]:
        out = []
        for s in result:
            try:
                out.append((s.get("metric", {}), float(s["value"][1])))
            except (KeyError, IndexError, TypeError, ValueError):
                continue
        return out


class Prometheus(_Instant):
    name = "prometheus"

    def query(self, promql: str, at: float) -> list[tuple[dict, float]]:
        return self.vector(self._get("/api/v1/query", {"query": promql, "time": f"{at:.3f}"}))

    def device_bytes(self, start: float, end: float) -> dict[str, dict[str, float]]:
        """ip -> {down, up} bytes transferred in [start, end] (increase() handles counter resets)."""
        out: dict[str, dict[str, float]] = {}
        q = f'sum by (ip, direction) (increase(fwpro_device_bytes_total[{_range(end - start)}]))'
        for labels, v in self.query(q, end):
            if labels.get("ip") and labels.get("direction") in ("down", "up"):
                out.setdefault(labels["ip"], {"down": 0.0, "up": 0.0})[labels["direction"]] = v
        return out

    def wans(self, start: float, end: float) -> dict[str, dict[str, float]]:
        rng = _range(end - start)
        out: dict[str, dict[str, float]] = {}
        for key, q in (
            ("availability", f"avg_over_time(fwpro_wan_up[{rng}])"),
            ("rx_bytes", f"increase(fwpro_wan_receive_bytes_total[{rng}])"),
            ("tx_bytes", f"increase(fwpro_wan_transmit_bytes_total[{rng}])"),
            ("latency_ms", f"avg_over_time(fwpro_wan_latency_ms[{rng}])"),
            ("loss_pct", f"avg_over_time(fwpro_wan_loss_percent[{rng}])"),
        ):
            for labels, v in self.query(q, end):
                if labels.get("wan"):
                    out.setdefault(labels["wan"], {})[key] = v
        return out


def _logql_str(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"')


class Loki(_Instant):
    name = "loki"

    def query(self, logql: str, at: float) -> list[tuple[dict, float]]:
        return self.vector(self._get("/loki/api/v1/query", {"query": logql, "time": str(int(at * 1e9))}))

    @staticmethod
    def selector(*, application: str | None = None, blocked: bool = False, ip: str | None = None,
                 domain: str | None = None) -> str:
        labels = ['job="fwpro-navigation"']
        if application:
            labels.append(f'application="{_logql_str(application)}"')
        if blocked:
            labels.append('action=~"deny|blocked"')
        sel = "{" + ", ".join(labels) + "}"
        if domain:
            sel += f' |= "{_logql_str(domain)}"'
        if ip:
            sel += f' | json client_ip="client_ip" | client_ip="{_logql_str(ip)}"'
        return sel

    def count_by(self, label: str, start: float, end: float, *, top: int = 25, extract: bool = False, **filters) -> dict[str, float]:
        sel = self.selector(**filters)
        if extract:  # high-cardinality fields stay in the log line: extract them at query time
            sel += f' | json {label}="{label}"'
        q = f"topk({top}, sum by ({label}) (count_over_time({sel} [{_range(end - start)}])))"
        return {labels.get(label, ""): v for labels, v in self.query(q, end)}

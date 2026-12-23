"""Control-plane client for the agent's local API."""

from __future__ import annotations

import ssl
from typing import Any

import httpx

from fwpro.state.models import DesiredState


# Suricata reads tens of thousands of rules twice when the IDS changes: once to validate, once to start.
APPLY_TIMEOUT = 280.0


class AgentUnavailable(RuntimeError):
    pass


class AgentClient:
    def __init__(self, url: str, token: str, timeout: float = 60.0, *, ca_file: str | None = None) -> None:
        """`ca_file`: for the HA peer (https://<sync ip>:8711), the peer's self-signed certificate,
        pinned: no public CA is trusted for this connection and the hostname is not checked (the
        certificate itself is the identity)."""
        verify: bool | ssl.SSLContext = True
        if url.startswith("unix://"):
            transport = httpx.HTTPTransport(uds=url.removeprefix("unix://"))
            base_url = "http://agent"
        else:
            transport, base_url = None, url
            if ca_file:
                verify = ssl.create_default_context(cafile=ca_file)
                verify.check_hostname = False
        self._http = httpx.Client(
            base_url=base_url, transport=transport, timeout=timeout, headers={"Authorization": f"Bearer {token}"}, verify=verify
        )

    def _call(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            resp = self._http.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise AgentUnavailable(f"agent unreachable: {exc}") from exc
        if resp.status_code == 409:
            raise ValueError(resp.json().get("detail", "conflict"))
        if resp.status_code >= 400:
            raise AgentUnavailable(f"agent error {resp.status_code}: {resp.text[:500]}")
        return resp.json()

    def status(self) -> dict:
        return self._call("GET", "/status")

    def ha_status(self) -> dict:
        return self._call("GET", "/ha/status")

    def apply(self, state: DesiredState, *, confirm_timeout_s: int | None = None, force: bool = False) -> dict:
        body = {"state": state.model_dump(mode="json"), "confirm_timeout_s": confirm_timeout_s, "force": force}
        return self._call("POST", "/apply", json=body, timeout=APPLY_TIMEOUT)

    def confirm(self) -> dict:
        return self._call("POST", "/confirm")

    def rollback(self) -> dict:
        return self._call("POST", "/rollback", timeout=APPLY_TIMEOUT)

    def wans(self) -> list[dict]:
        return self._call("GET", "/wans")

    def force_wan(self, wan_id: int) -> dict:
        return self._call("POST", "/wans/active", json={"wan_id": wan_id})

    def neighbors(self) -> list[dict]:
        return self._call("GET", "/neighbors")

    def navigation(self, params: dict) -> list[dict]:
        return self._call("GET", "/navigation", params=params)

    def navigation_usage(self, minutes: int = 60) -> dict:
        return self._call("GET", "/navigation/usage", params={"minutes": minutes})

    def interfaces(self) -> list[dict]:
        return self._call("GET", "/interfaces")

    def detect_interfaces(self) -> list[dict]:
        return self._call("POST", "/interfaces/detect")

    def nettool(self, tool: str, body: dict) -> dict:
        return self._call("POST", f"/nettools/{tool}", json=body)

    def dhcp_leases(self) -> dict:
        return self._call("GET", "/dhcp/leases")

    def metrics_current(self) -> dict:
        return self._call("GET", "/metrics/current")

    def metrics_history(self, minutes: int = 30) -> list[dict]:
        return self._call("GET", "/metrics/history", params={"minutes": minutes})

    def metrics_devices(self) -> list[dict]:
        return self._call("GET", "/metrics/devices")

    def metrics_device(self, ip: str) -> dict | None:
        try:
            return self._call("GET", f"/metrics/devices/{ip}")
        except AgentUnavailable as exc:
            if "404" in str(exc):
                return None
            raise

    def security_status(self) -> dict:
        return self._call("GET", "/security/status")

    def isolate(self, ip: str, ttl_minutes: int, reason: str, user: str) -> dict:
        return self._call("POST", "/security/isolate", json={"ip": ip, "ttl_minutes": ttl_minutes, "reason": reason, "user": user})

    def block(self, ip: str, ttl_minutes: int, reason: str, user: str) -> dict:
        return self._call("POST", "/security/block", json={"ip": ip, "ttl_minutes": ttl_minutes, "reason": reason, "user": user})

    def release(self, kind: str, ip: str, user: str) -> dict:
        return self._call("POST", "/security/release", json={"kind": kind, "ip": ip, "user": user})

    def update_rules(self) -> dict:
        return self._call("POST", "/security/rules/update")

    def antivirus_status(self) -> dict:
        return self._call("GET", "/antivirus/status")

    def antivirus_scans(self, limit: int = 200) -> dict:
        return self._call("GET", "/antivirus/scans", params={"limit": limit})

    def scan_file(self, data: bytes, filename: str, user: str) -> dict:
        return self._call("POST", "/antivirus/scan", params={"filename": filename, "client": user}, content=data,
                          headers={"Content-Type": "application/octet-stream"})

    def inspection_ca(self) -> dict:
        return self._call("GET", "/antivirus/ca")

    def quarantine(self) -> list[dict]:
        return self._call("GET", "/quarantine")

    def quarantine_release(self, sha256: str, user: str) -> dict:
        return self._call("POST", f"/quarantine/{sha256}/release", params={"user": user})

    def quarantine_delete(self, sha256: str, user: str) -> dict:
        return self._call("DELETE", f"/quarantine/{sha256}", params={"user": user})

    def sandbox_jobs(self) -> list[dict]:
        return self._call("GET", "/sandbox/jobs")

    def sandbox_submit(self, sha256: str) -> dict:
        return self._call("POST", f"/quarantine/{sha256}/sandbox")

    def runtime_iocs(self) -> list[dict]:
        return self._call("GET", "/iocs/runtime")

    def delete_runtime_ioc(self, type_: str, value: str) -> dict:
        return self._call("DELETE", f"/iocs/runtime/{type_}/{value}")

    def responses(self) -> list[dict]:
        return self._call("GET", "/security/responses")

    def events(self, after: int = 0) -> list[dict]:
        return self._call("GET", "/events", params={"after": after})

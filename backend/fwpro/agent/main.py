"""Entry point: `fwpro-agent` (systemd unit deploy/systemd/fwpro-agent.service)."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import sys
import threading
from pathlib import Path

from fwpro.agent.api import create_agent_app
from fwpro.agent.runner import SubprocessRunner
from fwpro.agent.service import AgentService
from fwpro.agent.store import EventLog, StateStore


def _read_token() -> str:
    if path := os.environ.get("FWPRO_AGENT_TOKEN_FILE"):
        return Path(path).read_text(encoding="utf-8").strip()
    token = os.environ.get("FWPRO_AGENT_TOKEN", "")
    if not token:
        sys.exit("FWPRO_AGENT_TOKEN or FWPRO_AGENT_TOKEN_FILE is required")
    return token


def _peer_server(service: AgentService, log_level: str):  # noqa: ANN202 - uvicorn.Server | None
    """HA (phase 8): the agent API over TLS on the sync link, for the control plane of the other
    node (configuration sync, status). Its own token; nftables only lets the peer's sync address in."""
    listen = os.environ.get("FWPRO_AGENT_PEER_LISTEN")  # e.g. 10.255.255.2:8711
    if not listen:
        return None
    import uvicorn

    host, _, port = listen.rpartition(":")
    token = Path(os.environ["FWPRO_AGENT_PEER_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    config = uvicorn.Config(create_agent_app(service, token), host=host, port=int(port), log_level=log_level,
                            ssl_certfile=os.environ["FWPRO_AGENT_TLS_CERT"], ssl_keyfile=os.environ["FWPRO_AGENT_TLS_KEY"])
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, name="peer-api", daemon=True).start()
    return server


def bind_socket(path: Path) -> socket.socket:
    """Listening unix socket that only root and the fwpro group (the API) may use.

    The umask is process-wide, so it is changed only while binding: left in place, every directory the
    agent creates later would lack the x bit, and it could not write its own backups inside them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o117)
    try:
        sock.bind(str(path))
    finally:
        os.umask(old_umask)
    return sock


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="fwpro-agent")
    parser.add_argument("--state-dir", default=os.environ.get("FWPRO_AGENT_STATE_DIR", "/var/lib/fwpro"))
    parser.add_argument("--socket", default=os.environ.get("FWPRO_AGENT_SOCKET", "/run/fwpro/agent.sock"))
    parser.add_argument("--no-health", action="store_true", help="disable the WAN health loop")
    parser.add_argument("--log-level", default=os.environ.get("FWPRO_LOG_LEVEL", "INFO"))
    args = parser.parse_args(argv)

    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if sys.platform != "linux":
        sys.exit("fwpro-agent manages nftables and iproute2 and only runs on Linux")
    if os.geteuid() != 0:
        sys.exit("fwpro-agent must run as root (CAP_NET_ADMIN, CAP_NET_RAW)")

    root = Path(args.state_dir)
    service = AgentService(SubprocessRunner(), StateStore(root), EventLog(root / "events.jsonl"))
    service.boot()  # data plane first: never wait for the API or the database
    try:
        service.start_icap()  # Secure File Gateway for Squid (localhost only)
    except OSError as exc:
        logging.getLogger("fwpro.agent").error("ICAP service not started: %s", exc)

    if not args.no_health:
        threading.Thread(target=service.run_health_loop, name="health", daemon=True).start()

    import uvicorn

    sock = bind_socket(Path(args.socket))
    config = uvicorn.Config(create_agent_app(service, _read_token()), log_level=args.log_level.lower())
    server = uvicorn.Server(config)

    peer = _peer_server(service, args.log_level.lower())

    def _shutdown(*_: object) -> None:
        service.stop()
        server.should_exit = True
        if peer is not None:
            peer.should_exit = True

    signal.signal(signal.SIGTERM, _shutdown)
    try:
        server.run(sockets=[sock])
    finally:
        service.stop()


if __name__ == "__main__":
    main()

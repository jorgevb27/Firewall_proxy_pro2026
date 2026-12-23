"""FastAPI application factory for the control plane."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from fwpro import __version__
from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import AppContext
from fwpro.api.routers import (
    antivirus, auth, config, config_items, devices, dhcp, ioc, logs, monitoring, navigation, network, notifications, realtime, reports,
    security, system, users,
)
from fwpro.core.config import Settings, get_settings
from fwpro.core.events import Event, EventBus
from fwpro.core.secretbox import SecretBox
from fwpro.api.ratelimit import RateLimiter
from fwpro.database import retention
from fwpro.security import policy
from fwpro.monitoring.overview import build_overview
from fwpro.database.session import make_engine, make_session_factory
from fwpro.monitoring.events import db_subscriber, sync_agent_events
from fwpro.navigation.feeds import FeedUpdater
from fwpro.notifications.service import Notifier
from fwpro.reports.service import ReportScheduler
from fwpro.ha.sync import PeerSync

log = logging.getLogger(__name__)


def _publish_event(ctx: AppContext, event: Event) -> None:
    ctx.hub.publish("event", event.model_dump(mode="json"))


def _on_agent_event(ctx: AppContext, event: Event) -> None:
    _publish_event(ctx, event)
    ctx.notifier.handle(event)  # agent events are stored by the poller, not published on the bus


def _notify_ticker(ctx: AppContext, stop: threading.Event) -> None:
    """Anti-spam summaries/digests and scheduled reports (spec §40, §58)."""
    while not stop.wait(ctx.settings.notify_tick_s):
        try:
            ctx.notifier.tick()
        except Exception:  # noqa: BLE001
            log.exception("notification tick failed")
        try:
            ctx.report_scheduler.tick()
        except Exception:  # noqa: BLE001
            log.exception("report scheduler failed")
        if time.monotonic() >= ctx.next_retention:
            ctx.next_retention = time.monotonic() + 3600
            try:
                with ctx.session_factory() as s:
                    deleted = retention.purge(s, policy.load(s))
                if any(deleted.values()):
                    log.info("retention purge: %s", deleted)
            except Exception:  # noqa: BLE001
                log.exception("retention purge failed")


def _ha_sync_loop(ctx: AppContext, stop: threading.Event) -> None:
    while not stop.wait(ctx.settings.ha_sync_s):
        ctx.peer_sync.tick()


def _feed_loop(updater: FeedUpdater, every_s: float, stop: threading.Event) -> None:
    while not stop.wait(every_s):
        try:
            updater.tick()
        except Exception:  # noqa: BLE001
            log.exception("domain list update failed")


def _peer_client(settings: Settings) -> AgentClient | None:
    if not settings.peer_agent_url:
        return None
    token = settings.peer_agent_token_file.read_text(encoding="utf-8").strip() if settings.peer_agent_token_file else ""
    ca = str(settings.peer_agent_ca_file) if settings.peer_agent_ca_file else None
    return AgentClient(settings.peer_agent_url, token, settings.agent_timeout_s, ca_file=ca)


def _event_poller(ctx: AppContext, stop: threading.Event) -> None:
    """Pull the agent's local event log into PostgreSQL. Failures are expected (agent restarting,
    database down) and only delay ingestion: the agent keeps the events on disk."""
    while not stop.wait(ctx.settings.agent_event_poll_s):
        try:
            with ctx.session_factory() as session:
                sync_agent_events(session, ctx.agent, on_event=lambda e: _on_agent_event(ctx, e))
        except AgentUnavailable:
            log.debug("agent unavailable; will retry")
        except Exception:  # noqa: BLE001
            log.exception("event ingestion failed")


def monitor_tick(ctx: AppContext) -> dict | None:
    """Refresh live data from the agent and push a snapshot to connected dashboards."""
    try:
        ctx.live.refresh(ctx.agent)
    except AgentUnavailable:
        pass  # the snapshot still goes out, flagged live.available=false
    with ctx.session_factory() as session:
        overview = build_overview(session, ctx.live)
    ctx.hub.publish("snapshot", overview)
    return overview


def _monitor_poller(ctx: AppContext, stop: threading.Event) -> None:
    while not stop.wait(ctx.settings.monitor_poll_s):
        if ctx.hub.clients == 0 and ctx.live.fresh(ctx.settings.monitor_poll_s * 6):
            continue  # nobody watching: refresh less often (requests still pull on demand)
        try:
            monitor_tick(ctx)
        except Exception:  # noqa: BLE001
            log.exception("monitor poll failed")


def create_app(
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    agent: AgentClient | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    session_factory = session_factory or make_session_factory(make_engine(settings.database_url))
    agent = agent or AgentClient(settings.agent_url, settings.agent_token.get_secret_value(), settings.agent_timeout_s)
    bus = EventBus()
    bus.subscribe(db_subscriber(session_factory))
    context = AppContext(settings=settings, session_factory=session_factory, agent=agent, bus=bus)
    bus.subscribe(lambda e: _publish_event(context, e))
    context.box = SecretBox.from_settings(settings)
    context.notifier = Notifier(session_factory, context.box)
    bus.subscribe(context.notifier.handle)
    context.peer_sync = PeerSync(session_factory, agent, _peer_client(settings))
    context.report_scheduler = ReportScheduler(session_factory, context.notifier, lambda: reports.sources_for(context))

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        context.hub.bind(asyncio.get_running_loop())
        stop = threading.Event()
        if settings.agent_event_poll_s > 0:
            threading.Thread(target=_event_poller, args=(context, stop), name="agent-events", daemon=True).start()
        if settings.monitor_poll_s > 0:
            threading.Thread(target=_monitor_poller, args=(context, stop), name="monitor", daemon=True).start()
        if settings.peer_agent_url and settings.ha_sync_s > 0:
            threading.Thread(target=_ha_sync_loop, args=(context, stop), name="ha-sync", daemon=True).start()
        if settings.feed_tick_s > 0:
            updater = FeedUpdater(session_factory, agent, bus.publish)
            threading.Thread(target=_feed_loop, args=(updater, settings.feed_tick_s, stop), name="domain-feeds", daemon=True).start()
        if settings.notify_tick_s > 0:
            threading.Thread(target=context.notifier.run_worker, args=(stop,), name="notify-worker", daemon=True).start()
            threading.Thread(target=_notify_ticker, args=(context, stop), name="notify-tick", daemon=True).start()
        yield
        stop.set()

    app = FastAPI(title="Sistema PRO API", version=__version__, lifespan=lifespan)
    app.state.ctx = context

    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])

    limiter = RateLimiter(settings.rate_limit_per_minute, settings.auth_rate_limit_per_minute)
    app.state.limiter = limiter

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        retry = limiter.check(request.client.host if request.client else "?", request.url.path)
        if retry is not None:
            return JSONResponse({"detail": "too many requests"}, status_code=429, headers={"Retry-After": str(int(retry))})
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/api/health", tags=["health"])
    def health() -> dict:
        db_ok = True
        try:
            with session_factory() as s:
                s.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            db_ok = False
        try:
            agent_status = agent.status()
            agent_ok = True
        except AgentUnavailable:
            agent_status, agent_ok = None, False
        return {
            "api": "ok",
            "version": __version__,
            "database": "ok" if db_ok else "down",
            "agent": "ok" if agent_ok else "down",
            "applied_version": agent_status.get("version") if agent_status else None,
        }

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(system.router)
    app.include_router(network.router)  # before the generic /api/wans/{id} routes
    app.include_router(ioc.router)  # before the generic /api/iocs/{id} routes
    app.include_router(monitoring.router)
    app.include_router(realtime.router)
    app.include_router(security.router)
    app.include_router(antivirus.router)
    app.include_router(notifications.router)
    app.include_router(reports.router)
    app.include_router(navigation.router)  # before /api/applications/{id}
    for r in config_items.routers:
        app.include_router(r)
    app.include_router(devices.router)
    app.include_router(dhcp.router)
    app.include_router(config.router)
    app.include_router(logs.router)
    return app

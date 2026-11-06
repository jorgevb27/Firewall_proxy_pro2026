"""WebSocket and Server-Sent Events streams (spec §18).

Authentication without putting the JWT in a URL (URLs end up in proxy logs):
* WebSocket: the first client message must be {"token": "<jwt>"} within 5 seconds.
* SSE (EventSource cannot send headers): POST /api/stream/ticket with the bearer token returns a
  single-use ticket valid for 30 seconds, used as ?ticket=.
"""

import asyncio
import json
import secrets
import threading
import time

import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import StreamingResponse

from fwpro.api.deps import AppContext, ctx, decode_claims, require
from fwpro.database.models import User
from fwpro.security.rbac import has_permission

router = APIRouter(tags=["realtime"])

_tickets: dict[str, tuple[int, float]] = {}
_tickets_lock = threading.Lock()
TICKET_TTL_S = 30


def _authorize_token(c: AppContext, token: str) -> User | None:
    try:
        claims = decode_claims(c, token)
    except jwt.PyJWTError:
        return None
    with c.session_factory() as s:
        user = s.get(User, int(claims["sub"]))
        if user is None or not user.is_active or claims.get("tv") != user.token_version:
            return None
        if not has_permission(user.role, "events:read"):
            return None
        s.expunge(user)
        return user


@router.websocket("/api/ws")
async def websocket(ws: WebSocket) -> None:
    c: AppContext = ws.app.state.ctx
    await ws.accept()
    try:
        first = await asyncio.wait_for(ws.receive_text(), timeout=5)
        token = json.loads(first).get("token", "")
    except (asyncio.TimeoutError, ValueError, AttributeError, WebSocketDisconnect):
        await ws.close(code=4401)
        return
    user = await asyncio.to_thread(_authorize_token, c, token)
    if user is None:
        await ws.close(code=4401)
        return
    queue = c.hub.subscribe()
    try:
        await ws.send_text(json.dumps({"type": "hello", "data": {"user": user.username}}))
        if c.hub.last_snapshot is not None:
            await ws.send_text(json.dumps({"type": "snapshot", "data": c.hub.last_snapshot}, default=str))
        while True:
            message = await queue.get()
            await ws.send_text(message)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        c.hub.unsubscribe(queue)


@router.post("/api/stream/ticket")
def stream_ticket(user: User = Depends(require("events:read"))) -> dict:
    ticket = secrets.token_urlsafe(24)
    now = time.time()
    with _tickets_lock:
        for t, (_, exp) in list(_tickets.items()):
            if exp < now:
                del _tickets[t]
        _tickets[ticket] = (user.id, now + TICKET_TTL_S)
    return {"ticket": ticket, "expires_in": TICKET_TTL_S}


@router.get("/api/stream")
async def stream(request: Request, ticket: str = Query(min_length=10, max_length=64)) -> StreamingResponse:
    c: AppContext = request.app.state.ctx
    with _tickets_lock:
        entry = _tickets.pop(ticket, None)
    if entry is None or entry[1] < time.time():
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired ticket")

    queue = c.hub.subscribe()

    async def events():
        try:
            if c.hub.last_snapshot is not None:
                yield f"event: snapshot\ndata: {json.dumps(c.hub.last_snapshot, default=str)}\n\n"
            while not await request.is_disconnected():
                try:
                    message = await asyncio.wait_for(queue.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                kind = json.loads(message)["type"]
                yield f"event: {kind}\ndata: {message}\n\n"
        finally:
            c.hub.unsubscribe(queue)

    return StreamingResponse(events(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

import os
import stat
import threading
import time

import httpx
import uvicorn
from fastapi import FastAPI

from fwpro.agent.main import bind_socket
from fwpro.agent.store import StateStore


def test_socket_is_private_and_the_agent_can_still_create_directories(tmp_path):
    before = os.umask(0o022)
    try:
        sock = bind_socket(tmp_path / "run" / "agent.sock")
        assert stat.S_IMODE(os.stat(tmp_path / "run" / "agent.sock").st_mode) == 0o660
        backup = StateStore(tmp_path / "state").new_backup({"a.json": "{}"})
        assert stat.S_IMODE(backup.stat().st_mode) == 0o755  # 0o660 made the first apply fail
        sock.close()
    finally:
        os.umask(before)


def test_uvicorn_serves_on_it_without_loosening_it(tmp_path):
    path = tmp_path / "agent.sock"
    app = FastAPI()
    app.get("/ping")(lambda: {"ok": True})
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    t = threading.Thread(target=server.run, kwargs={"sockets": [bind_socket(path)]}, daemon=True)
    t.start()
    deadline = time.time() + 5
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), base_url="http://agent") as c:
        assert c.get("/ping").json() == {"ok": True}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
    server.should_exit = True
    t.join(5)

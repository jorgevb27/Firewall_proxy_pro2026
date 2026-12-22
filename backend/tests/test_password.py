import argparse

from sqlalchemy import select

from fwpro import cli
from fwpro.database.models import AuditLog, User
from tests.conftest import PASSWORD

NEW = "una-clave-nueva-larga"


def change(client, h, current, new):
    return client.post("/api/auth/password", json={"current_password": current, "new_password": new}, headers=h)


def signin(client, password):
    return client.post("/api/auth/login", json={"username": "root", "password": password}).status_code


def test_change_own_password(client, login, session_factory):
    h = login()
    assert change(client, {}, PASSWORD, NEW).status_code == 401
    assert change(client, h, PASSWORD, "corta").status_code == 422
    assert change(client, h, PASSWORD, PASSWORD).status_code == 409
    r = change(client, h, PASSWORD, NEW)
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401  # old session closed
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).status_code == 200
    assert signin(client, PASSWORD) == 401 and signin(client, NEW) == 200
    with session_factory() as s:
        logs = [str(vars(a)) for a in s.scalars(select(AuditLog))]
    assert any("auth.password_change" in l for l in logs) and not any(NEW in l for l in logs)


def test_wrong_current_password_locks(client, login):
    h = login()
    assert [change(client, h, "mala", NEW).status_code for _ in range(4)] == [401, 401, 401, 423]


def test_console_reset(client, login, session_factory, monkeypatch):
    h = login()
    for _ in range(3):
        signin(client, "mala")
    assert signin(client, PASSWORD) == 423
    monkeypatch.setattr(cli, "_session", session_factory)
    monkeypatch.setenv("FWPRO_NEW_PASSWORD", NEW)
    cli.cmd_set_password(argparse.Namespace(username="root"))
    assert signin(client, NEW) == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401

import time

import pytest
from pydantic import SecretStr

from fwpro.api.ratelimit import RateLimiter
from fwpro.core.config import Settings
from fwpro.core.secretbox import SecretBox, SecretBoxError
from fwpro.database.models import AuditLog, User
from fwpro.security import totp
from fwpro.security.tokens import create_token, decode_token
from tests.conftest import PASSWORD

# ---------------------------------------------------------------------------- TOTP


def test_totp_rfc6238_vectors():
    # RFC 6238 appendix B, SHA-1 secret "12345678901234567890" (8 digits there; 6 here = last 6)
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    for t, expected8 in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
        assert totp.code_at(secret, t // 30) == expected8[-6:]


def test_totp_window_and_replay():
    s = totp.new_secret()
    now = 1_700_000_000
    code = totp.code_at(s, now // 30)
    step = totp.verify(s, code, now=now)
    assert step == now // 30
    assert totp.verify(s, code, last_step=step, now=now) is None  # replay
    assert totp.verify(s, totp.code_at(s, now // 30 - 1), now=now) is not None  # 30 s drift
    assert totp.verify(s, totp.code_at(s, now // 30 - 3), now=now) is None
    assert totp.verify(s, "12345", now=now) is None and totp.verify(s, "abcdef", now=now) is None


def test_provisioning_uri_and_qr():
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "ana")
    assert uri.startswith("otpauth://totp/Sistema%20PRO%3Aana?secret=JBSWY3DPEHPK3PXP") and "period=30" in uri
    assert totp.qr_svg(uri).startswith("<svg")


def test_recovery_codes():
    codes = totp.new_recovery_codes()
    assert len(set(codes)) == 10 and all(len(c) == 11 and c[5] == "-" for c in codes)
    assert totp.hash_recovery(codes[0].upper()) == totp.hash_recovery(codes[0])


# ---------------------------------------------------------------------------- tokens and secrets


def test_jwt_rotation_and_type():
    old, new = "o" * 40, "n" * 40
    tok = create_token(old, user_id=1, role="admin", token_version=0, ttl_minutes=5)
    with pytest.raises(Exception):
        decode_token(new, tok)
    assert decode_token(new, tok, previous=old)["typ"] == "access"


def test_secretbox_multi_key_rotation():
    from cryptography.fernet import Fernet

    a, b = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    old = SecretBox.from_settings(Settings(database_url="sqlite://", jwt_secret=SecretStr("j" * 40), secrets_key=SecretStr(a)))
    token = old.encrypt("bot-token")
    both = SecretBox.from_settings(Settings(database_url="sqlite://", jwt_secret=SecretStr("j" * 40), secrets_key=SecretStr(f"{b}\n{a}")))
    assert both.decrypt(token) == "bot-token"
    rotated = both.rotate(token)
    only_new = SecretBox.from_settings(Settings(database_url="sqlite://", jwt_secret=SecretStr("j" * 40), secrets_key=SecretStr(b)))
    assert only_new.decrypt(rotated) == "bot-token"
    with pytest.raises(SecretBoxError):
        only_new.decrypt(token)


def test_rate_limiter():
    t = [0.0]
    rl = RateLimiter(5, 2, clock=lambda: t[0])
    assert all(rl.check("1.1.1.1", "/api/devices") is None for _ in range(5))
    assert rl.check("1.1.1.1", "/api/devices") is not None
    assert rl.check("2.2.2.2", "/api/devices") is None  # per client
    assert rl.check("1.1.1.1", "/api/health") is None  # exempt
    assert rl.check("3.3.3.3", "/api/auth/login") is None and rl.check("3.3.3.3", "/api/auth/login") is None
    assert rl.check("3.3.3.3", "/api/auth/login") is not None
    t[0] = 61
    assert rl.check("1.1.1.1", "/api/devices") is None


# ---------------------------------------------------------------------------- MFA flow (API)


def _login(client, username="root"):
    return client.post("/api/auth/login", json={"username": username, "password": PASSWORD}).json()


def _enroll(client, headers):
    setup = client.post("/api/auth/mfa/setup", headers=headers).json()
    assert setup["qr_svg"].startswith("<svg")
    code = totp.code_at(setup["secret"], int(time.time() // 30))
    r = client.post("/api/auth/mfa/enable", json={"code": code}, headers=headers)
    assert r.status_code == 200, r.text
    return setup["secret"], r.json()


def test_mfa_enrollment_and_login(client, login, session_factory):
    h = login()
    secret, enabled = _enroll(client, h)
    assert len(enabled["recovery_codes"]) == 10 and enabled["session"]["access_token"]
    assert client.get("/api/auth/me", headers=h).status_code == 401  # old sessions revoked on enable

    step1 = _login(client)
    assert step1["mfa_required"] and "access_token" not in step1
    # the MFA-step token is not a session
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {step1['mfa_token']}"}).status_code == 401
    assert client.post("/api/auth/mfa/verify", json={"mfa_token": step1["mfa_token"], "code": "000000"}).status_code == 401
    # the enable code's step is consumed: the next code (accepted within the drift window) is needed
    code = totp.code_at(secret, int(time.time() // 30) + 1)
    ok = client.post("/api/auth/mfa/verify", json={"mfa_token": step1["mfa_token"], "code": code}).json()
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {ok['access_token']}"}).json()
    assert me["mfa_enabled"]
    # the same code cannot be used twice
    step1b = _login(client)
    assert client.post("/api/auth/mfa/verify", json={"mfa_token": step1b["mfa_token"], "code": code}).status_code == 401
    # a recovery code works once
    rc = enabled["recovery_codes"][0]
    assert client.post("/api/auth/mfa/verify", json={"mfa_token": step1b["mfa_token"], "code": rc}).status_code == 200
    assert client.post("/api/auth/mfa/verify", json={"mfa_token": _login(client)["mfa_token"], "code": rc}).status_code == 401
    with session_factory() as s:
        u = s.query(User).filter_by(username="root").one()
        assert len(u.mfa_recovery) == 9 and secret not in (u.mfa_secret_enc or "")


def test_mfa_failures_lock_the_account(client, login):
    h = login()
    _enroll(client, h)
    tok = _login(client)["mfa_token"]
    for _ in range(3):  # login_max_failures=3 in the test settings
        client.post("/api/auth/mfa/verify", json={"mfa_token": tok, "code": "111111"})
    assert client.post("/api/auth/login", json={"username": "root", "password": PASSWORD}).status_code == 423


def test_policy_forces_enrollment(client, login, make_user):
    admin = login()
    r = client.put("/api/system/security-policy", json={"mfa_required_roles": ["admin"]}, headers=admin)
    assert r.status_code == 200
    make_user("ana", "admin")
    assert client.get("/api/system/security-policy", headers=admin).json()["users_without_mfa"] == ["ana"]
    step = _login(client, "ana")
    assert step["enroll_required"] and "access_token" not in step
    eh = {"Authorization": f"Bearer {step['enroll_token']}"}
    assert client.get("/api/devices", headers=eh).status_code == 401  # enrollment token: MFA endpoints only
    assert client.get("/api/auth/mfa", headers=eh).json() == {"enabled": False, "required": True, "recovery_codes_left": 0}
    _, enabled = _enroll(client, eh)
    sess = {"Authorization": f"Bearer {enabled['session']['access_token']}"}
    assert client.get("/api/devices", headers=sess).status_code == 200
    code = "123456"
    assert client.post("/api/auth/mfa/disable", json={"password": PASSWORD, "code": code}, headers=sess).status_code == 409


def test_disable_and_admin_reset(client, login, make_user, session_factory):
    admin = login()
    make_user("bob", "monitor")
    bob = {"Authorization": f"Bearer {_login(client, 'bob')['access_token']}"}
    secret, enabled = _enroll(client, bob)
    bob = {"Authorization": f"Bearer {enabled['session']['access_token']}"}
    bad = client.post("/api/auth/mfa/disable", json={"password": "wrong-password!", "code": "000000"}, headers=bob)
    assert bad.status_code == 401
    uid = next(u["id"] for u in client.get("/api/users", headers=admin).json() if u["username"] == "bob")
    r = client.post(f"/api/users/{uid}/mfa/reset", headers=admin)
    assert r.status_code == 200 and not r.json()["mfa_enabled"]
    assert client.get("/api/auth/me", headers=bob).status_code == 401
    assert "access_token" in _login(client, "bob")
    with session_factory() as s:
        assert s.query(AuditLog).filter_by(action="user.mfa_reset").count() == 1


def test_rate_limit_on_login(client, make_user):
    client.app.state.limiter.auth_per_minute = 3
    codes = [client.post("/api/auth/login", json={"username": "nobody", "password": "x"}).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]


def test_retention_purges_old_rows(client, login, session_factory):
    from datetime import datetime, timedelta, timezone

    from fwpro.core.events import Event
    from fwpro.monitoring.events import store_event

    h = login()
    with session_factory() as s:
        old = datetime.now(timezone.utc) - timedelta(days=400)
        store_event(s, Event(type="ids.alert", source="t", description="viejo", timestamp=old))
        store_event(s, Event(type="ids.alert", source="t", description="nuevo"))
        s.commit()
    r = client.post("/api/system/retention/run", headers=h).json()
    assert r["deleted"]["events"] == 1 and r["deleted"]["audit"] == 0
    viewer = login("v", "admin")
    assert client.post("/api/system/retention/run", headers=viewer).status_code == 403

import os

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from fwpro.api.app import create_app
from fwpro.core.config import Settings
from fwpro.database.models import Base, User
from fwpro.database.session import make_engine, make_session_factory
from fwpro.security.passwords import hash_password
from tests.fakes import FakeAgentClient

PASSWORD = "correct-horse-battery"


@pytest.fixture
def session_factory():
    # Set FWPRO_TEST_DATABASE_URL to run the suite against a real (disposable!) PostgreSQL.
    engine = make_engine(os.environ.get("FWPRO_TEST_DATABASE_URL", "sqlite://"))
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture
def agent():
    return FakeAgentClient()


@pytest.fixture
def settings():
    return Settings(database_url="sqlite://", jwt_secret=SecretStr("x" * 48), agent_event_poll_s=0, monitor_poll_s=0,
                    notify_tick_s=0, feed_tick_s=0, login_max_failures=3)


@pytest.fixture
def client(settings, session_factory, agent):
    app = create_app(settings, session_factory, agent)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def make_user(session_factory):
    def _make(username: str, role: str) -> None:
        with session_factory() as s:
            s.add(User(username=username, role=role, password_hash=hash_password(PASSWORD)))
            s.commit()

    return _make


@pytest.fixture
def login(client, make_user):
    def _login(username: str = "root", role: str = "superadmin") -> dict:
        make_user(username, role)
        r = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    return _login

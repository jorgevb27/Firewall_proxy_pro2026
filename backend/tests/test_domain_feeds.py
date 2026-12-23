from datetime import datetime, timedelta, timezone

import pytest

from fwpro.database import settings as repo
from fwpro.database.models import ConfigVersion
from fwpro.navigation import feeds
from fwpro.navigation.feeds import FeedError, FeedUpdater, fetch, read_feed, without_allowed
from tests.test_api import build_network

NAMES = [f"malo{i}.example" for i in range(1500)]


class Env:
    def __init__(self, client, h, sf, agent):
        self.client, self.h, self.sf, self.agent = client, h, sf, agent
        self.now, self.text, self.events, self.fetches = datetime(2026, 12, 23, tzinfo=timezone.utc), "\n".join(NAMES), [], 0
        agent.status = lambda: {"version": agent.applied[-1].version, "pending_confirmation": None}
        self.updater = FeedUpdater(sf, agent, self.events.append, self._fetch, lambda: self.now)

    def _fetch(self, url):
        self.fetches += 1
        return self.text

    def add(self, name, domains=()):
        return self.client.post("/api/domain-lists", json={"name": name, "domains": list(domains)}, headers=self.h).json()["id"]

    def domains(self, name="maliciosos"):
        return next(x["domains"] for x in self.client.get("/api/domain-lists", headers=self.h).json() if x["name"] == name)

    def apply(self):
        assert self.client.post("/api/config/apply", json={}, headers=self.h).json()["status"] == "applied"

    def pending(self):
        return self.client.get("/api/config/status", headers=self.h).json()["pending"]

    def feed(self):
        return self.client.get("/api/domain-lists/feeds", headers=self.h).json()["maliciosos"]


@pytest.fixture
def env(client, login, session_factory, agent):
    h = login()
    build_network(client, h)
    e = Env(client, h, session_factory, agent)
    e.add("maliciosos", ["viejo.example"])
    e.allow = e.add("permitidos")
    with session_factory() as s:
        repo.put_raw(s, repo.DOMAIN_FEEDS, {"maliciosos": {"url": "https://lista.example/x.txt"}})
        s.commit()
    e.apply()
    return e


def test_updates_once_a_day_and_confirms(env):
    env.updater.tick()
    assert env.domains() == sorted(NAMES) and env.agent.confirmed and not env.pending()
    n = len(env.agent.applied)
    env.updater.tick()
    assert env.fetches == 1
    env.now += timedelta(hours=25)
    env.updater.tick()
    assert env.fetches == 2 and len(env.agent.applied) == n  # same content: nothing to apply
    assert env.feed()["error"] is None


@pytest.mark.parametrize("text", ["", "<html>error</html>", "\n".join(NAMES[:20])])
def test_damaged_download_keeps_the_list_and_retries_in_an_hour(env, text):
    env.text, n = text, len(env.agent.applied)
    env.updater.tick()
    env.updater.tick()
    assert env.domains() == ["viejo.example"] and len(env.agent.applied) == n and env.fetches == 1
    assert "dañada" in env.feed()["error"]
    env.now += timedelta(hours=1)
    env.updater.tick()
    assert env.fetches == 2 and len(env.events) == 1
    env.text = "\n".join(NAMES)
    env.now += timedelta(hours=1)
    env.updater.tick()
    assert len(env.domains()) == 1500 and env.feed()["error"] is None


def test_never_applies_the_changes_of_the_administrator(env):
    env.add("a-medias", ["x.example"])
    n = len(env.agent.applied)
    env.updater.tick()
    assert len(env.agent.applied) == n and env.domains() == ["viejo.example"] and "sin aplicar" in env.feed()["error"]


def test_failed_apply_restores_the_list(env):
    env.agent.next_result = {"ok": False, "error": "x", "rolled_back": True}
    env.updater.tick()
    assert env.domains() == ["viejo.example"] and not env.pending() and env.feed()["error"]


def test_no_internet_after_applying_goes_back(env, session_factory):
    calls = []
    env.agent.nettool = lambda *_: {"ok": False}
    env.agent.rollback = lambda: calls.append(1) or {"ok": True}
    env.updater.tick()
    assert calls and not env.agent.confirmed and env.domains() == ["viejo.example"] and not env.pending()
    with session_factory() as s:
        assert [v.status for v in s.query(ConfigVersion).order_by(ConfigVersion.version)] == ["applied", "rolled_back"]


def test_exception_is_released_without_waiting_a_day(env):
    env.updater.tick()
    env.client.post(f"/api/domain-lists/{env.allow}/import", json={"text": "www.malo7.example"}, headers=env.h)
    env.apply()
    env.updater.tick()
    assert "malo7.example" not in env.domains() and len(env.domains()) == 1499
    env.updater.tick()
    assert env.fetches == 2


def test_essential_sites_are_never_blocked():
    assert without_allowed(["com", "google.com", "phish.google.com", "a.ok.example", "malo.example"], ["ok.example"]) == ["phish.google.com", "malo.example"]
    assert "google.com" not in read_feed("\n".join([*NAMES, "google.com"]), [], 0)


def test_only_https_sources():
    with pytest.raises(FeedError):
        fetch("http://lista.example/x")
    assert feeds.PROTECTED

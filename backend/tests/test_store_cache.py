from pathlib import Path

from fwpro.agent.store import StateStore
from tests.factories import sample_state


def test_current_is_parsed_once_until_it_changes(tmp_path, monkeypatch):
    store, reads = StateStore(tmp_path), []
    load = store._load
    monkeypatch.setattr(store, "_load", lambda p: reads.append(p) or load(p))
    assert store.current() is None
    store.commit(sample_state(version=1))
    assert [store.current().version for _ in range(5)] == [1] * 5 and len(reads) == 1
    store.commit(sample_state(version=2))
    assert store.current().version == 2 and store.previous().version == 1
    store.revert_commit()
    assert store.current().version == 1
    Path(store.current_path).unlink()
    assert store.current() is None

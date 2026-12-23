from fwpro.antivirus.engine import ClamAVEngine


def test_hidden_version_is_not_shown_as_a_version(monkeypatch):
    monkeypatch.setattr(ClamAVEngine, "_command", lambda self, cmd: "COMMAND UNAVAILABLE")
    info = ClamAVEngine().info()
    assert info["available"] and info["version"] == "ClamAV" and info["db_date"] is None

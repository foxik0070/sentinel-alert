"""A device the owner confirmed as known is stored on the server and survives later saves."""
import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def tmp_settings(monkeypatch, tmp_path):
    import app as _app
    monkeypatch.setattr(_app, "_NET_SETTINGS_FILE", str(tmp_path / "net_settings.json"))


def _client():
    import app as _app
    c = TestClient(_app.app)
    c.cookies.set("sa_token", _app._make_token("a"))
    return c


def _dev(c, mac):
    return c.get("/api/network/settings").json()["devices"][mac]


def test_known_flag_is_stored():
    c = _client()
    assert c.post("/api/network/settings", json={"mac": "AA:BB:CC:00:00:01", "known": True}).status_code == 200
    assert _dev(c, "aa:bb:cc:00:00:01")["known"] is True


def test_default_is_not_known():
    c = _client()
    c.post("/api/network/settings", json={"mac": "aa:bb:cc:00:00:02", "hostname": "x"})
    assert _dev(c, "aa:bb:cc:00:00:02")["known"] is False


def test_later_save_keeps_known():
    # The device detail modal saves without the flag; that must not make the device "new" again.
    c = _client()
    c.post("/api/network/settings", json={"mac": "aa:bb:cc:00:00:03", "known": True})
    c.post("/api/network/settings", json={"mac": "aa:bb:cc:00:00:03", "hostname": "printer", "type": "printer"})
    d = _dev(c, "aa:bb:cc:00:00:03")
    assert d["known"] is True and d["hostname"] == "printer"

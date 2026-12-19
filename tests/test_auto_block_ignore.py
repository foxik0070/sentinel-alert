"""Networks from [mikrotik] auto_block_ignore are never blocked automatically
(work addresses came through the proxy and got a one-week block)."""
import os

import app
import conf

_CORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "03-core.js")


def test_address_in_network_is_not_blocked(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_AUTO_BLOCK_IGNORE", ["198.51.100.0/24", "203.0.113.7"])
    assert app._auto_block_ignored("198.51.100.160")
    assert app._auto_block_ignored("203.0.113.7")
    assert not app._auto_block_ignored("203.0.113.8")
    assert not app._auto_block_ignored("not-an-ip")


def test_bad_record_is_harmless(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_AUTO_BLOCK_IGNORE", ["nesmysl", "198.51.100.0/24"])
    assert app._auto_block_ignored("198.51.100.1")


def test_public_globe_gets_websocket():
    """For a logged-out user loadStatic() failed on 401 and the websocket did not connect."""
    src = open(_CORE, encoding="utf-8").read()
    assert ".finally(connectWS)" in src
    assert "if (!_isAuthenticated) { loadCountryPolygons(); return; }" in src


def test_public_config_location_only(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "HOME_LAT", 49.83512)
    monkeypatch.setattr(app, "HOME_LON", 18.16391)
    with TestClient(app.app) as k:
        assert k.get("/api/public/config").status_code == 401, "nothing without login"
        k.cookies.set("sa_token", app._make_token("a"))
        d = k.get("/api/public/config").json()
    assert d["home_lat"] == 49.8 and d["home_lon"] == 18.2
    assert set(d) == {"home_lat", "home_lon", "home_country", "work_mode"}, "nothing extra (IP, settings)"


def test_whitelist_applies_to_manual_and_bulk(monkeypatch):
    """All blocking paths go through mikrotik.block_ip/block_ips_batch."""
    import mikrotik
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24"])
    called = []
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (called.append(c), (True, ""))[1])
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    ok, err = mikrotik.block_ip("198.51.100.5", "rucne", "1w")
    assert ok is False and "whitelist" in err and not called
    n, _ = mikrotik.block_ips_batch(["198.51.100.5", "203.0.113.9"], "bulk", "1w")
    assert n == 1 and "198.51.100.5" not in called[0] and "203.0.113.9" in called[0]


def test_bulk_block_admin_only():
    src = open(os.path.join(os.path.dirname(_CORE), "..", "..", "routes", "firewall.py"), encoding="utf-8").read()
    i = src.index("async def mikrotik_block_batch")
    assert "require_admin=True" in src[i:i + 400]

"""Aegis is optional: without the Sentinel service token nothing about it is shown."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


@pytest.mark.parametrize("host,token,expected", [
    ("", "", False),
    ("192.0.2.1", "", False),
    ("", "x" * 32, False),
    ("192.0.2.1", "x" * 32, True),
])
def test_aegis_flag_follows_service_token(monkeypatch, host, token, expected):
    import conf
    monkeypatch.setattr(conf, "MIKROTIK_HOST", host)
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", token)
    import app as _app
    from fastapi.testclient import TestClient
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("a"))
        assert k.get("/api/config").json()["aegis_enabled"] is expected


def test_aegis_elements_hidden_by_default():
    html = open(os.path.join(_STATIC, "index.html"), encoding="utf-8").read()
    # MikroTik tile; the globe no longer colours Aegis blocks separately (blocked sources are dimmed)
    assert html.count('aegis-only hidden') == 1
    ui = open(os.path.join(_STATIC, "js", "00-ui.js"), encoding="utf-8").read()
    assert "!_lastCfg.aegis_enabled) return null" in ui

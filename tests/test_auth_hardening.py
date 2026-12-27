"""Logout revokes the token, the proxy header is trusted only from this machine,
and the login limit counts the forwarded client, not the local proxy."""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _req(peer, headers=None, cookies=None):
    from starlette.datastructures import Headers
    return SimpleNamespace(client=SimpleNamespace(host=peer), headers=Headers(headers or {}),
                           cookies=cookies or {}, method="GET")


def test_logout_revokes_token():
    import app as _app
    from fastapi.testclient import TestClient
    with TestClient(_app.app) as k:
        tok = _app._make_token("a")
        k.cookies.set("sa_token", tok)
        assert k.get("/api/config").status_code == 200
        k.post("/api/logout")
        _app._revoked_cache.clear()           # as after a restart: only the DB remembers
        k.cookies.set("sa_token", tok)          # the copied cookie
        assert k.get("/api/config").status_code == 401
    assert _app._token_role(_app._make_token("v")) == "v"   # other tokens unaffected


def test_proxy_header_only_from_loopback(monkeypatch):
    import app as _app
    import conf
    monkeypatch.setattr(conf, "AUTH_TRUST_PROXY_HEADER", "X-Forwarded-User")
    h = {"X-Forwarded-User": "someone"}
    assert _app._request_role(_req("127.0.0.1", h)) == "a"
    assert _app._request_role(_req("192.168.1.50", h)) is None
    assert _app._request_role(_req("10.0.0.5", h)) is None


def test_client_ip_behind_local_proxy():
    import app as _app
    assert _app._client_ip(_req("127.0.0.1", {"X-Real-IP": "203.0.113.7"})) == "203.0.113.7"
    assert _app._client_ip(_req("127.0.0.1", {"X-Forwarded-For": "192.0.2.66, 203.0.113.8"})) == "203.0.113.8"
    assert _app._client_ip(_req("127.0.0.1", {"X-Real-IP": "192.0.2.66", "X-Forwarded-For": "203.0.113.8"})) == "0.0.0.0"
    # from elsewhere the header is ignored (it could be forged)
    assert _app._client_ip(_req("198.51.100.4", {"X-Real-IP": "203.0.113.7"})) == "198.51.100.4"

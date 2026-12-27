"""Login only through LDAP; the local account from the config is for emergencies, directly
from localhost and never with the default password admin."""
from fastapi.testclient import TestClient
from starlette.requests import Request

import app as _app
import conf


def _req(host, headers=None):
    scope = {"type": "http", "client": (host, 50000), "headers":
             [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]}
    return Request(scope)


def test_direct_from_localhost():
    assert _app._direct_from_localhost(_req("127.0.0.1"))
    assert _app._direct_from_localhost(_req("::1"))
    assert not _app._direct_from_localhost(_req("192.168.77.10"))
    assert not _app._direct_from_localhost(_req("127.0.0.1", {"X-Forwarded-For": "8.8.8.8"})), \
        "through a reverse proxy it comes from loopback, but it is not localhost"


def test_default_password_never():
    assert not _app._local_account_allowed(_req("127.0.0.1"), "admin")
    assert not _app._local_account_allowed(_req("127.0.0.1"), "")
    assert _app._local_account_allowed(_req("127.0.0.1"), "strong-pass-x")


def test_local_account_rejected_from_outside(monkeypatch):
    monkeypatch.setattr(conf, "AUTH_USERNAME", "admin")
    monkeypatch.setattr(conf, "AUTH_PASSWORD", "strong-pass-x")
    monkeypatch.setattr(_app.ldapauth, "authenticate", lambda u, p: None)
    with TestClient(_app.app) as k:   # client "testclient", not loopback
        r = k.post("/api/login", json={"username": "admin", "password": "strong-pass-x"})
    assert r.status_code == 401

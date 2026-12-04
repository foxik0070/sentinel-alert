"""Prihlaseni jen pres LDAP; lokalni ucet z configu je nouzovy, primo
z localhostu a nikdy s vychozim heslem admin."""
from fastapi.testclient import TestClient
from starlette.requests import Request

import app as _app
import conf


def _req(host, headers=None):
    scope = {"type": "http", "client": (host, 50000), "headers":
             [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]}
    return Request(scope)


def test_primo_z_localhostu():
    assert _app._primo_z_localhostu(_req("127.0.0.1"))
    assert _app._primo_z_localhostu(_req("::1"))
    assert not _app._primo_z_localhostu(_req("192.168.2.10"))
    assert not _app._primo_z_localhostu(_req("127.0.0.1", {"X-Forwarded-For": "8.8.8.8"})), \
        "pres reverzni proxy prichazi z loopbacku, ale neni to localhost"


def test_vychozi_heslo_nikdy():
    assert not _app._lokalni_ucet_povolen(_req("127.0.0.1"), "admin")
    assert not _app._lokalni_ucet_povolen(_req("127.0.0.1"), "")
    assert _app._lokalni_ucet_povolen(_req("127.0.0.1"), "silne-heslo-x")


def test_lokalni_ucet_zvencku_neprojde(monkeypatch):
    monkeypatch.setattr(conf, "AUTH_USERNAME", "admin")
    monkeypatch.setattr(conf, "AUTH_PASSWORD", "silne-heslo-x")
    monkeypatch.setattr(_app.ldapauth, "authenticate", lambda u, p: None)
    with TestClient(_app.app) as k:   # klient "testclient", ne loopback
        r = k.post("/api/login", json={"username": "admin", "password": "silne-heslo-x"})
    assert r.status_code == 401

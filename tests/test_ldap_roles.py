"""Only an assigned role gives access: an LDAP account without one sees the notice page and nothing else."""
import hashlib
import hmac
import re
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app as _app
import conf
import ldapauth


@pytest.fixture(autouse=True)
def ldap(monkeypatch, tmp_path):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setattr(conf, "LDAP_ENABLED", True)
    monkeypatch.setattr(conf, "LDAP_ADMINS", ["boss"])
    monkeypatch.setattr(conf, "LDAP_VIEWERS", ["Reader"])
    monkeypatch.setattr(conf, "LDAP_DEFAULT_ROLE", "")
    monkeypatch.setattr(conf, "LDAP_ROLE_REQUEST_CONTACT", "admins@example.org")
    # the directory accepts every password "right"
    monkeypatch.setattr(ldapauth, "authenticate",
                        lambda u, p: (ldapauth._role_from_config(u) or ldapauth.ROLE_NONE) if p == "right" else None)


def _login(c, user, password="right"):
    return c.post("/api/login", json={"username": user, "password": password})


def test_role_only_from_the_lists_or_default(monkeypatch):
    assert ldapauth._role_from_config("boss") == ldapauth.ROLE_ADMIN
    assert ldapauth._role_from_config("reader") == ldapauth.ROLE_VIEWER
    assert ldapauth._role_from_config("stranger") is None
    monkeypatch.setattr(conf, "LDAP_DEFAULT_ROLE", "viewer")
    assert ldapauth._role_from_config("stranger") == ldapauth.ROLE_VIEWER


def test_no_role_login_gives_no_session():
    with TestClient(_app.app) as c:
        r = _login(c, "stranger")
        assert r.status_code == 403 and r.json()["no_role"] is True and r.json()["ok"] is False
        assert "sa_token" not in c.cookies
        assert c.get("/api/auth/status").json()["authenticated"] is False


def test_no_role_session_is_refused_by_every_route():
    with TestClient(_app.app) as c:
        _login(c, "stranger")
        checked = 0
        # the schema, not app.routes: newer FastAPI does not list the routes of included routers there
        for path, operations in _app.app.openapi()["paths"].items():
            if not (path.startswith("/api/") or path in ("/metrics", "/feed.xml",
                                                                        "/alertmanager-rules.yml")):
                continue
            if path in ("/api/login", "/api/logout", "/api/auth/status") or path.startswith(("/api/webhook",
                                                                                            "/api/heartbeat")):
                continue
            url = re.sub(r"\{[^}]+\}", "1", path)
            for method in (m.upper() for m in operations):
                r = c.request(method, url, json={})
                assert r.status_code in (401, 403, 422), (method, path, r.status_code)
                if r.status_code == 422:        # body validation ran before the login check
                    continue
                checked += 1
        assert checked > 50
        assert c.get("/healthz").json() == {"status": "ok"}
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/ws/live") as ws:
                ws.receive_json()


def test_no_role_sees_the_notice_in_both_languages():
    with TestClient(_app.app) as c:
        _login(c, "stranger<b>")
        r = c.get("/", follow_redirects=False)
        assert r.status_code in (302, 307) and r.headers["location"] == "/no-role"
        r = c.get("/no-role")
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        assert "stranger&lt;b&gt;" in r.text and "stranger<b>" not in r.text
        assert "superadmin" in r.text and 'data-l="cs"' in r.text and 'data-l="en"' in r.text
        assert "mailto:admins@example.org?subject=" in r.text
        assert not re.search(r"<script(?![^>]*\bsrc=)", r.text), "the CSP forbids inline scripts"
        c.post("/api/logout")
        assert c.get("/no-role", follow_redirects=False).headers["location"] == "/"


def test_notice_needs_the_signed_cookie():
    with TestClient(_app.app) as c:
        c.cookies.set("sa_norole", f"{int(time.time())}.c3RyYW5nZXI.{'0' * 64}")
        assert c.get("/no-role", follow_redirects=False).headers["location"] == "/"


def test_role_assigned_meanwhile_opens_the_application(monkeypatch):
    with TestClient(_app.app) as c:
        _login(c, "stranger")
        monkeypatch.setattr(conf, "LDAP_VIEWERS", ["stranger"])
        r = c.get("/no-role", follow_redirects=False)
        assert r.headers["location"] == "/" and "sa_token" in c.cookies
        assert c.get("/api/auth/status").json()["role"] == "viewer"


def test_no_role_login_ends_the_previous_session():
    with TestClient(_app.app) as c:
        _login(c, "boss")
        old = c.cookies["sa_token"]
        _login(c, "stranger")
        assert "sa_token" not in c.cookies
        assert _app._token_role(old) is None


def test_taking_the_role_away_ends_the_session(monkeypatch):
    with TestClient(_app.app) as c:
        assert _login(c, "boss").json()["role"] == "admin"
        assert c.get("/api/auth/status").json()["role"] == "admin"
        monkeypatch.setattr(conf, "LDAP_ADMINS", [])
        monkeypatch.setattr(conf, "LDAP_VIEWERS", ["boss"])
        assert c.get("/api/auth/status").json()["role"] == "viewer"
        monkeypatch.setattr(conf, "LDAP_VIEWERS", [])
        assert c.get("/api/auth/status").json()["authenticated"] is False
        assert c.get("/api/config").status_code == 401


def test_ldap_session_ends_when_ldap_is_switched_off(monkeypatch):
    with TestClient(_app.app) as c:
        _login(c, "reader")
        monkeypatch.setattr(conf, "LDAP_ENABLED", False)
        assert c.get("/api/config").status_code == 401


def test_viewer_cookie_from_before_the_upgrade_is_refused():
    """It carries no name, so nobody can tell whether its owner has a role."""
    payload = f"{int(time.time())}.v.0123456789abcdef"
    old = payload + "." + hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    assert _app._token_role(old) is None
    assert _app._token_role(_app._make_token("v")) == "v"      # local viewer and SSO keep working


def test_local_accounts_keep_working(monkeypatch):
    monkeypatch.setattr(conf, "AUTH_USERNAME", "admin")
    monkeypatch.setattr(conf, "AUTH_PASSWORD", "strong-pass-x")
    monkeypatch.setattr(conf, "AUTH_VIEWER_USERNAME", "look")
    monkeypatch.setattr(conf, "AUTH_VIEWER_PASSWORD", "strong-pass-y")
    monkeypatch.setattr(conf, "AUTH_TOTP_SECRET", "")
    with TestClient(_app.app, client=("127.0.0.1", 50000)) as c:
        assert _login(c, "admin", "strong-pass-x").json()["role"] == "admin"
        assert c.get("/api/config").status_code == 200
        _login(c, "stranger")
        assert _login(c, "look", "strong-pass-y").json()["role"] == "viewer"
        assert "sa_norole" not in c.cookies
        assert c.get("/api/config").status_code == 200


def test_wrong_password_stays_a_failure():
    with TestClient(_app.app) as c:
        assert _login(c, "stranger", "wrong").status_code == 401
        assert "sa_norole" not in c.cookies

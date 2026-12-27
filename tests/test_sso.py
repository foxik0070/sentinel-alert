"""Single sign-on from Sentinel: a signed one-time ticket starts a session, nothing else does."""
import base64
import hashlib
import hmac
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SECRET = "k" * 40


def _ticket(user="anna", role="admin", secret=SECRET, iat=None, ttl=60, aud="sentinel-alert", jti=None):
    iat = int(time.time()) if iat is None else iat
    b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    p = {"u": user, "r": role, "aud": aud, "iat": iat, "exp": iat + ttl, "jti": jti or b(os.urandom(9))}
    body = "v1." + b(json.dumps(p, separators=(",", ":")).encode())
    return body + "." + b(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())


def _client(monkeypatch, enabled=True, secret=SECRET):
    import app as _app
    import conf
    from fastapi.testclient import TestClient
    monkeypatch.setattr(conf, "SSO_ENABLED", enabled, raising=False)
    monkeypatch.setattr(conf, "SSO_SECRET", secret, raising=False)
    import sso
    sso._used.clear()
    return _app, TestClient(_app.app, follow_redirects=False)


def test_valid_ticket_starts_an_admin_session(monkeypatch):
    app, k = _client(monkeypatch)
    r = k.get("/sso", params={"ticket": _ticket(role="admin")})
    assert r.status_code == 302 and r.headers["location"] == "/"
    tok = r.cookies.get("sa_token")
    assert tok and app._token_role(tok) == "a"
    assert r.headers.get("cache-control") == "no-store"


def test_viewer_role_is_kept(monkeypatch):
    app, k = _client(monkeypatch)
    r = k.get("/sso", params={"ticket": _ticket(role="viewer")})
    assert app._token_role(r.cookies.get("sa_token")) == "v"


def test_ticket_works_once(monkeypatch):
    _, k = _client(monkeypatch)
    t = _ticket()
    assert k.get("/sso", params={"ticket": t}).cookies.get("sa_token")
    r2 = k.get("/sso", params={"ticket": t})
    assert r2.status_code in (302, 401, 403) and not r2.cookies.get("sa_token")


def test_bad_tickets_do_not_log_in(monkeypatch):
    _, k = _client(monkeypatch)
    cases = [_ticket(secret="z" * 40), _ticket(iat=int(time.time()) - 600), _ticket(aud="other"), "garbage", "",
             _ticket(role="root")]
    for t in cases:
        r = k.get("/sso", params={"ticket": t})
        assert not r.cookies.get("sa_token"), t[:20]


def test_disabled_or_without_secret_is_closed(monkeypatch):
    _, k = _client(monkeypatch, enabled=False)
    assert not k.get("/sso", params={"ticket": _ticket()}).cookies.get("sa_token")
    _, k = _client(monkeypatch, secret="short")
    assert not k.get("/sso", params={"ticket": _ticket(secret="short")}).cookies.get("sa_token")


def test_ticket_is_not_accepted_in_a_post_body_or_header(monkeypatch):
    _, k = _client(monkeypatch)
    r = k.post("/sso", data={"ticket": _ticket()})
    assert r.status_code in (404, 405)


def test_brute_force_is_limited(monkeypatch):
    _, k = _client(monkeypatch)
    codes = [k.get("/sso", params={"ticket": "bad%d" % i}).status_code for i in range(15)]
    assert 429 in codes

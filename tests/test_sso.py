"""Single sign-on from Sentinel: a signed one-time ticket starts a session, nothing else does."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SECRET = "k" * 40


@pytest.fixture(autouse=True)
def own_database(tmp_path, monkeypatch):
    import app as _app
    monkeypatch.setattr(_app, "DB_PATH", str(tmp_path / "alerts.db"))
    import routes.auth
    routes.auth._sso_attempts.clear()
    routes.auth._revoke_attempts.clear()
    return tmp_path


def _ticket(user="anna", role="admin", secret=SECRET, iat=None, ttl=60, aud="sentinel-alert", jti=None, **more):
    iat = int(time.time()) if iat is None else iat
    b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    p = {"u": user, "r": role, "aud": aud, "iat": iat, "exp": iat + ttl, "jti": jti or b(os.urandom(9)), **more}
    body = "v1." + b(json.dumps(p, separators=(",", ":")).encode())
    return body + "." + b(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())


def _client(monkeypatch, enabled=True, secret=SECRET):
    import app as _app
    import conf
    from fastapi.testclient import TestClient
    monkeypatch.setattr(conf, "SSO_ENABLED", enabled, raising=False)
    monkeypatch.setattr(conf, "SSO_SECRET", secret, raising=False)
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


@pytest.mark.parametrize("path,aud", [("/sso", "sentinel-alert"), ("/sso/globe", "sentinel-alert-globe")])
def test_a_used_ticket_stays_used_after_a_restart(monkeypatch, own_database, path, aud):
    """The second attempt runs in a new process that knows only the database."""
    _, k = _client(monkeypatch)
    used, fresh = _ticket(aud=aud), _ticket(aud=aud)
    assert k.get(path, params={"ticket": used}).status_code == 302
    code = ("import sys, app_core, sso; app_core.DB_PATH = sys.argv[1]; "
            "print([bool(sso.accept(t, sys.argv[2], aud=sys.argv[3])) for t in sys.argv[4:]])")
    r = subprocess.run([sys.executable, "-c", code, str(own_database / "alerts.db"), SECRET, aud, used, fresh, fresh], capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert r.stdout.strip().endswith("[False, True, False]"), r.stdout + r.stderr


@pytest.mark.parametrize("path,aud", [("/sso", "sentinel-alert"), ("/sso/globe", "sentinel-alert-globe")])
def test_a_ticket_that_cannot_be_noted_is_refused(monkeypatch, own_database, path, aud):
    app, k = _client(monkeypatch)
    monkeypatch.setattr(app, "DB_PATH", str(own_database / "missing" / "alerts.db"))
    r = k.get(path, params={"ticket": _ticket(aud=aud)})
    assert r.status_code == 401 and not r.cookies.get("sa_token") and not r.cookies.get("sa_globe")


def test_two_at_once_get_one_session():
    import sso
    t, got = _ticket(), []
    ts = [threading.Thread(target=lambda: got.append(bool(sso.accept(t, SECRET)))) for _ in range(8)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert sorted(got) == [False] * 7 + [True]


def test_old_ids_are_removed(own_database):
    import sqlite3
    import app_core
    app_core._revoke_sso_user("anna", int(time.time()))
    conn = sqlite3.connect(str(own_database / "alerts.db"))
    conn.execute("INSERT INTO revoked_tokens VALUES ('used:old', 1)")
    conn.commit()
    assert app_core._use_ticket("new", int(time.time()) + 60)
    assert sorted(r[0] for r in conn.execute("SELECT sig FROM revoked_tokens")) == ["sso:anna", "ticket:anna", "used:new"]
    conn.close()


PATHS = [("/sso", "sentinel-alert"), ("/sso/globe", "sentinel-alert-globe")]


def _revoke(k, user="anna", **kw):
    return k.post("/api/sso/revoke", json={"ticket": _ticket(user=user, role="", aud="sentinel-alert-revoke", **kw)}).status_code


@pytest.mark.parametrize("path,aud", PATHS)
@pytest.mark.parametrize("skew", [-25, 0, 25])
def test_a_ticket_from_before_the_revocation_is_refused(monkeypatch, path, aud, skew):
    """Decided by the clock of Sentinel alone, which may differ from ours by `skew`."""
    _, k = _client(monkeypatch)
    now = int(time.time()) + skew
    assert _revoke(k, iat=now) == 200
    for iat, code in ((now - 5, 401), (now, 401), (now + 1, 302)):
        assert k.get(path, params={"ticket": _ticket(user="Anna", aud=aud, iat=iat)}).status_code == code, iat - now
    assert k.get(path, params={"ticket": _ticket(user="bob", aud=aud, iat=now - 5)}).status_code == 302
    assert _revoke(k, iat=now) == 200                     # the account can be revoked again in the same second


@pytest.mark.parametrize("path,aud", PATHS)
def test_a_revocation_counts_for_tickets_after_a_restart(monkeypatch, own_database, path, aud):
    _, k = _client(monkeypatch)
    now = int(time.time())
    assert _revoke(k, iat=now) == 200
    code = ("import sys, app_core, sso; app_core.DB_PATH = sys.argv[1]; "
            "print([bool(sso.accept(t, sys.argv[2], aud=sys.argv[3])) for t in sys.argv[4:]])")
    r = subprocess.run([sys.executable, "-c", code, str(own_database / "alerts.db"), SECRET, aud, _ticket(aud=aud, iat=now - 5),
                        _ticket(aud=aud, iat=now + 1)], capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert r.stdout.strip().endswith("[False, True]"), r.stdout + r.stderr


def test_refused_tickets_do_not_hold_back_a_revocation(monkeypatch):
    _, k = _client(monkeypatch)
    assert [k.get("/sso", params={"ticket": "bad"}).status_code for _ in range(11)][-1] == 429
    assert _revoke(k) == 200
    assert [k.post("/api/sso/revoke", json={"ticket": "bad"}).status_code for _ in range(11)] == [401] * 10 + [429]
    assert _revoke(k) == 200


def test_refused_revocations_do_not_hold_back_a_sign_in(monkeypatch):
    _, k = _client(monkeypatch)
    for _ in range(11):
        k.post("/api/sso/revoke", json={"ticket": "bad"})
    assert k.get("/sso", params={"ticket": _ticket()}).status_code == 302


def _ended_until(app_core, user="anna"):
    """The two stored times of an account: sessions (our clock) and tickets (the clock of Sentinel)."""
    conn = app_core._revoked_conn()
    try:
        return [conn.execute("SELECT until FROM revoked_tokens WHERE sig = ?", (k + user,)).fetchone()[0] - app_core._TOKEN_TTL for k in ("sso:", "ticket:")]
    finally:
        conn.close()


def test_a_late_revocation_leaves_the_new_sign_in(monkeypatch):
    """Alert was down for 10 minutes: what was open at the removal ends, who came back since then stays."""
    import app_core
    import db_init
    _, k = _client(monkeypatch)
    monkeypatch.setattr(db_init, "DB_PATH", app_core.DB_PATH)
    db_init.init()
    now, real, sessions = int(time.time()), time.time, {}
    for name, ago in (("before", 700), ("just after", 520), ("back", 500), ("last minute", 30)):
        monkeypatch.setattr(app_core.time, "time", lambda a=ago: real() - a)
        sessions[name] = app_core._make_token("a", sso_user="anna"), app_core._make_globe_session("anna")
    monkeypatch.setattr(app_core.time, "time", real)
    assert _revoke(k, iat=now - 600, ttl=660, ago=600) == 200
    for name, (web, globe) in sessions.items():
        stays = name in ("back", "last minute")
        assert (app_core._token_role(web) == "a") is stays, name
        assert (k.get("/embed/globe/state", headers={"Cookie": "sa_globe=" + globe}).status_code == 200) is stays, name
    assert k.get("/sso", params={"ticket": _ticket(iat=now - 1)}).status_code == 302


@pytest.mark.parametrize("more", [{}, {"ago": 0}, {"ago": 45}, {"ago": -5}, {"ago": 86401}, {"ago": 10 ** 40}, {"ago": "600"}, {"ago": None},
                                  {"ago": 600.5}, {"ago": True}, {"ago": [600]}])
def test_an_odd_or_missing_ago_ends_everything_until_now(monkeypatch, more):
    import app_core
    _, k = _client(monkeypatch)
    now = int(time.time())
    assert _revoke(k, iat=now - 600, ttl=660, **more) == 200
    assert now <= _ended_until(app_core)[0] <= time.time()


def test_a_late_repetition_does_not_move_a_newer_revocation_back(monkeypatch):
    import app_core
    _, k = _client(monkeypatch)
    now = int(time.time())
    assert _revoke(k, iat=now, ago=0) == 200
    before = _ended_until(app_core)
    assert _revoke(k, iat=now - 3600, ttl=3660, ago=3600) == 200
    assert _ended_until(app_core) == before and before[1] == now

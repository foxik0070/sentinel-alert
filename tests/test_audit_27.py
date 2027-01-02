"""Audit of 2026-12-27: blocking under load, sessions and secrets, installer, backups, history in the browser."""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app as alert_app
import app_core
import collector
import conf
import db_init
import feed
import honeypot
import ldapauth
import mikrotik
import runtime
import totp

ROOT = Path(__file__).resolve().parent.parent
IP = "8.8.4.4"
SECRET = "k" * 40


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "alerts.db")
    monkeypatch.setattr(alert_app, "DB_PATH", path)
    monkeypatch.setattr(db_init, "DB_PATH", path)
    monkeypatch.setattr(collector, "DB_PATH", path)
    db_init.init()
    return path


@pytest.fixture
def router(monkeypatch):
    """Alert with SSH push; `answer(cmd)` decides what the router says. Returns the list of sent commands."""
    sent = []

    def use(answer):
        monkeypatch.setattr(mikrotik, "_run", lambda cmd, timeout=10: (sent.append(cmd), answer(cmd))[1])
        return sent
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(conf, "MIKROTIK_HOST", "192.0.2.1")
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    monkeypatch.setattr(mikrotik, "_pending", {})
    monkeypatch.setattr(mikrotik, "_save_queue", lambda: None)
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    return use


# ── The broadcaster ───────────────────────────────────────────────────────

class _Client:
    def __init__(self, reads=True):
        self.got, self.reads, self.closed = [], reads, False

    async def send_json(self, ev):
        if not self.reads:
            await asyncio.sleep(3600)
        self.got.append(ev)

    async def close(self, code=1000):
        self.closed = True


def _broadcast(monkeypatch, clients, events, seconds=0.3, until=lambda: True):
    async def run():
        queue = asyncio.Queue()
        monkeypatch.setattr(runtime, "_broadcast_queue", queue)
        for name in ("_clients", "_clients_auth"):
            monkeypatch.setattr(runtime, name, set(clients))
        monkeypatch.setattr(runtime, "_outbox", {})
        for ev in events:
            queue.put_nowait(ev)
        task = asyncio.ensure_future(runtime._broadcaster())
        await asyncio.sleep(seconds)
        for _ in range(100):                 # a busy machine needs longer
            if until():
                break
            await asyncio.sleep(0.1)
        task.cancel()
        return set(runtime._clients)
    return asyncio.run(run())


def test_a_client_that_does_not_read_holds_back_nobody(monkeypatch):
    stuck, fine = _Client(reads=False), _Client()
    _broadcast(monkeypatch, [stuck, fine], [{"type": "log", "msg": str(i)} for i in range(5)])
    assert [e["msg"] for e in fine.got] == list("01234")


def test_a_client_that_does_not_read_is_disconnected(monkeypatch):
    monkeypatch.setattr(runtime, "OUTBOX_MAX", 3)
    stuck, fine = _Client(reads=False), _Client()

    async def paced():
        for name in ("_clients", "_clients_auth"):
            monkeypatch.setattr(runtime, name, {stuck, fine})
        monkeypatch.setattr(runtime, "_outbox", {})
        for i in range(10):
            for ws in list(runtime._clients):
                runtime._deliver(ws, {"type": "log", "i": i})
            await asyncio.sleep(0)
            await asyncio.sleep(0.01)
        return set(runtime._clients)
    assert asyncio.run(paced()) == {fine}
    assert stuck.closed and len(fine.got) == 10


def test_an_event_that_breaks_the_broadcaster_does_not_end_blocking(monkeypatch):
    client = _Client()
    monkeypatch.setattr(runtime, "_short_block", lambda ev: 1 / 0 if ev.get("bad") else False)
    _broadcast(monkeypatch, [client], [{"type": "log", "bad": True}, {"type": "log", "msg": "next"}])
    assert [e.get("msg") for e in client.got] == ["next"]


def test_hits_add_up_within_a_day_only(monkeypatch):
    now = [100000.0]
    monkeypatch.setattr(runtime.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(runtime, "_auto_hits", {})
    assert [runtime._count_hit(IP, 3), runtime._count_hit(IP, 3)] == [1, 2]
    now[0] += runtime.HITS_WINDOW + 1
    assert [runtime._count_hit(IP, 3) for _ in range(3)] == [1, 2, 3]
    monkeypatch.setattr(runtime, "MAX_HIT_ADDRESSES", 2)
    runtime._count_hit("9.9.9.9", 3)
    runtime._count_hit("1.1.1.1", 3)
    assert list(runtime._auto_hits) == ["9.9.9.9", "1.1.1.1"]


@pytest.mark.parametrize("ip,blocked", [("192.168.77.1", False), ("127.0.0.1", False), ("9.9.9.9", False), (IP, True)])
def test_a_playbook_blocks_public_addresses_only(monkeypatch, router, ip, blocked):
    sent = router(lambda cmd: (True, ""))
    monkeypatch.setattr(conf, "MODE_TYPE", "home")
    monkeypatch.setattr(conf, "MIKROTIK_AUTO_BLOCK_IGNORE", ["9.9.9.0/24"])
    monkeypatch.setattr(runtime, "_auto_blocked", app_core._Recent())
    monkeypatch.setattr(runtime, "_audit", lambda *a: None)
    runtime.playbook_block(ip, "playbook:r")
    time.sleep(0.2)
    assert any(ip in c for c in sent) == blocked


# ── The router ────────────────────────────────────────────────────────────

REFUSALS = ["not enough permissions (9)", "syntax error (line 1 column 5)", "failure: out of memory", "out of memory",
            "std failure: not allowed (9)", "script error: x", "no such command", "input does not match any value of list",
            "expected end of command (line 1 column 9)"]


@pytest.mark.parametrize("text", REFUSALS)
def test_a_refused_block_is_not_a_success(router, text):
    router(lambda cmd: (True, text + "\r\n"))
    assert mikrotik.block_ip(IP, "c", "1w")[0] is False


@pytest.mark.parametrize("text", REFUSALS)
def test_a_refused_batch_is_not_a_success(router, text):
    import blocks
    router(lambda cmd: (True, text if " add " in cmd else ""))
    n, err = mikrotik.block_ips_batch([IP, "9.9.9.9"], "c", "1w")
    assert n == 0 and text.strip() in err and blocks.valid() == []


def test_a_partly_refused_batch_counts_what_is_on_the_router(router):
    import blocks
    listing = ' 0 list=blocked_ips address=9.9.9.9 creation-time=2026-12-02 04:22:40 dynamic=yes'
    router(lambda cmd: (True, "failure: out of memory" if " add " in cmd else listing))
    n, err = mikrotik.block_ips_batch([IP, "9.9.9.9"], "c", "1w")
    assert n == 1 and "out of memory" in err and [b["ip"] for b in blocks.valid()] == ["9.9.9.9"]


def test_a_refused_batch_is_said_to_the_user(router, monkeypatch, db):
    router(lambda cmd: (True, "not enough permissions" if " add " in cmd else ""))
    with TestClient(alert_app.app) as c:
        c.cookies.set("sa_token", alert_app._make_token("a"))
        d = c.post("/api/mikrotik/block-batch", json={"ips": [IP]}).json()
    assert d["ok"] is False and d["blocked"] == 0 and "not enough permissions" in d["error"]


def test_a_router_that_is_down_is_not_asked_for_every_address(router):
    up = [False]
    sent = router(lambda cmd: (True, "") if up[0] else (False, "timed out"))
    for i in range(1, 50):
        assert not mikrotik.block_ip(f"9.9.9.{i}", "c", "1w")[0]
    assert len(sent) == 1 and len(mikrotik._pending) == 49
    up[0] = True
    assert mikrotik.retry_pending() == 49 and mikrotik._pending == {}
    assert mikrotik.block_ip(IP, "c", "1w")[0] and IP in sent[-1]


def test_a_block_waiting_in_the_queue_is_tried_and_audited_once(monkeypatch, router, db):
    sent = router(lambda cmd: (False, "timed out"))
    audit = []
    for name, value in (("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home"), ("MIKROTIK_AUTO_BLOCK_THRESHOLD", 1),
                        ("MIKROTIK_ESCALATION", ""), ("MIKROTIK_AUTO_BLOCK_IGNORE", [])):
        monkeypatch.setattr(conf, name, value)
    monkeypatch.setattr(runtime, "_auto_blocked", app_core._Recent())
    monkeypatch.setattr(runtime, "_auto_hits", {})
    monkeypatch.setattr(runtime, "_audit", lambda *a: audit.append(a))
    _broadcast(monkeypatch, [], [{"type": "attack", "source": "honeypot", "src_ip": IP}] * 20, until=lambda: mikrotik._pending)
    assert len(sent) == 1 and audit == [] and list(mikrotik._pending) == [IP]


@pytest.mark.parametrize("handler,body", [("mikrotik_block", {"ip": IP}), ("mikrotik_unblock", {"ip": IP}),
                                          ("mikrotik_rule_toggle", {"type": "filter", "index": 1, "enable": False})])
def test_a_slow_router_does_not_stop_the_rest(monkeypatch, router, handler, body):
    """The handlers run in the event loop: ssh has to run elsewhere."""
    import routes.firewall as fw
    where = []
    off = []

    def answer(cmd):
        where.append(threading.current_thread())
        if "print" in cmd:
            return True, f" 1 {'X' if off else ' '}  chain=input action=drop\n"
        off.append(cmd)
        return True, ""
    router(answer)
    for name, value in (("_is_authed", lambda *a, **k: True), ("_has_service_token", lambda r: False),
                        ("_client_ip", lambda r: "192.0.2.5"), ("_audit", lambda *a: None),
                        ("_auto_blocked", app_core._Recent())):
        monkeypatch.setattr(fw, name, value)
    monkeypatch.setattr(fw.asyncio, "run_coroutine_threadsafe", lambda coro, loop: coro.close())
    assert asyncio.run(getattr(fw, handler)(None, body))["ok"]
    assert where and threading.main_thread() not in where


# ── /feed/router ──────────────────────────────────────────────────────────

@pytest.fixture
def router_feed(monkeypatch, tmp_path):
    import router_watch
    from routes import feed as rfeed
    monkeypatch.setattr(rfeed, "_snapshots", {})
    monkeypatch.setattr(rfeed, "_is_public_ip", lambda ip: True)
    monkeypatch.setattr(rfeed, "_auto_block_ignored", lambda ip: False)
    monkeypatch.setattr(rfeed, "_router_token", lambda request, conn: ({"id": 1}, None))
    monkeypatch.setattr(rfeed, "_db", lambda: type("C", (), {"close": lambda self: None})())
    monkeypatch.setattr(router_watch, "FULL_STATE_PATH", str(tmp_path / "full.json"))
    monkeypatch.setattr(router_watch, "list_size", None)
    monkeypatch.setattr(conf, "FEED_ROUTER", True)
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", False)

    def fetch():
        got, page, pages = [], 1, 1
        while page <= pages:
            request = type("R", (), {"query_params": {"page": str(page)}})()
            text = rfeed.router_page(request).body.decode()
            assert len(text) < 63 * 1024, "RouterOS would cut it"
            lines = text.split("\n")
            pages = int(lines[0].split()[2])
            assert lines[-1] == f"END {len(lines) - 2}"
            got += [line.split()[0] for line in lines[1:-1]]
            page += 1
        assert pages <= rfeed.MAX_PAGES, "the script of the router refuses more"
        return got, pages
    return rfeed, router_watch, fetch


def _addresses(n):
    return [f"203.{100 + i // 40000}.{100 + i // 200 % 150}.{i % 200 + 1}" for i in range(n)]


@pytest.mark.parametrize("n,pages", [(1500, 2), (8000, 5), (12500, 5)])
def test_every_block_reaches_the_router(router_feed, n, pages):
    import blocks
    ips = _addresses(n)
    assert len(set(ips)) == n
    blocks.record(ips, "c", 0)
    got, used = router_feed[2]()
    assert sorted(got) == sorted(ips) and used == pages


def test_a_list_over_the_limit_is_reported(router_feed, monkeypatch):
    import blocks
    rfeed, watch, fetch = router_feed
    monkeypatch.setattr(rfeed, "PAGE", 2)
    monkeypatch.setattr(rfeed, "MAX_PAGE", 2)
    said = []
    monkeypatch.setattr(watch.alerts, "notify", lambda *a, **k: said.append(a))
    watch.full_tick(None)
    assert watch.full_finding() is None
    blocks.record(_addresses(11), "c", 0)
    assert len(fetch()[0]) == 10
    watch.full_tick(None)
    watch.full_tick(None)
    f = watch.full_finding()
    assert len(said) == 1 and f["status"] == "active" and "11" in f["message"] and "10" in f["message"]
    blocks.forget(_addresses(2))
    fetch()
    watch.full_tick(None)
    assert len(said) == 2 and watch.full_finding()["status"] == "ok"


def test_the_feed_cache_does_not_grow(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(feed.time, "time", lambda: now[0])
    feed.reset_state()
    for hour in range(48):
        now[0] += 3600
        feed.cached((hour, 3, ""), 300, list)
    assert len(feed._cache) == 1
    feed.reset_state()


# ── fail2ban ──────────────────────────────────────────────────────────────

def test_a_repeated_ban_is_reported_again(db, monkeypatch):
    listed = [IP]
    monkeypatch.setattr(collector, "_banned", {})
    monkeypatch.setattr(collector.geoip, "lookup", lambda ip: (1.0, 1.0, "X", "Y"))
    monkeypatch.setattr(collector.subprocess, "check_output",
                        lambda *a, **k: "`- Banned IP list:\t" + " ".join(listed) + "\n")

    def age(**kw):
        with sqlite3.connect(db) as c:
            c.execute("UPDATE ban_history SET timestamp=?", ((datetime.now() - timedelta(**kw)).isoformat(),))

    assert [len(collector.poll_host("h")) for _ in range(2)] == [1, 0]
    age(days=8)
    assert collector.poll_host("h") == []                   # still the same ban
    listed.clear()
    assert collector.poll_host("h") == []
    listed.append(IP)
    assert len(collector.poll_host("h")) == 1               # banned anew
    collector._banned["h2"] = set()
    assert collector.poll_host("h2") == []                  # the same attack seen by another host
    age(days=8)
    collector._banned.clear()                               # restart: what is recorded is not news
    assert collector.poll_host("h") == []


# ── Backups, maintenance, MQTT ────────────────────────────────────────────

def test_old_backups_of_other_programs_stay(tmp_path, monkeypatch):
    from routes import data
    monkeypatch.setattr(data, "BACKUP_DIR", str(tmp_path))
    foreign = ["zeta.db", "nextcloud-1.tar.gz", "alerts-old.db", "alerts-20260101-000000.db.keep"]
    foreign += [f"app{i}.db" for i in range(9)]
    own = [f"alerts-202612{d:02d}-040000.db" for d in range(1, 11)]
    own += [f"alerts-data-202612{d:02d}-040001.tar.gz" for d in range(1, 11)]
    for name in foreign + own:
        (tmp_path / name).touch()
    data._prune_backups(7)
    left = set(os.listdir(tmp_path))
    assert set(foreign) <= left
    assert sorted(left - set(foreign)) == sorted(n for n in own if int(re.search(r"202612(\d\d)", n)[1]) > 3)


def test_the_summary_needs_no_request_for_mqtt(db):
    from routes.attacks import summary
    assert alert_app.summary is summary and summary()["attacks_today"] == 0
    assert "asyncio.to_thread(summary)" in (ROOT / "app.py").read_text()


def test_nightly_maintenance_deletes_old_rows_only(db):
    with sqlite3.connect(db) as c:
        c.executemany("INSERT INTO attacks (ts, src_ip) VALUES (?, ?)",
                      [("2020-01-01T00:00:00", IP), (datetime.now().isoformat(), IP)])
    assert alert_app._db_maintenance() == (1, 0)
    assert "asyncio.to_thread(_db_maintenance)" in (ROOT / "app.py").read_text()


# ── Sessions ──────────────────────────────────────────────────────────────

def _ticket(user="anna", role="admin", aud="sentinel-alert"):
    now = int(time.time())
    b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
    p = {"u": user, "aud": aud, "iat": now, "exp": now + 60, "jti": b(os.urandom(9)), **({"r": role} if role else {})}
    body = "v1." + b(json.dumps(p).encode())
    return body + "." + b(hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).digest())


@pytest.fixture
def sso(monkeypatch, db):
    from routes import auth
    monkeypatch.setattr(conf, "SSO_ENABLED", True)
    monkeypatch.setattr(conf, "SSO_SECRET", SECRET)
    monkeypatch.setattr(auth, "_sso_attempts", {})
    return TestClient(alert_app.app, follow_redirects=False)


def _sign_in(client, **kw):
    return client.get("/sso", params={"ticket": _ticket(**kw)}).cookies["sa_token"]


def test_an_administrator_from_sentinel_is_signed_in_for_hours_not_days(sso, monkeypatch):
    admin, viewer = _sign_in(sso), _sign_in(sso, user="ben", role="viewer")
    assert (app_core._token_role(admin), app_core._token_role(viewer)) == ("a", "v")
    later = time.time() + app_core._SSO_ADMIN_TTL + 5
    monkeypatch.setattr(app_core.time, "time", lambda: later)
    assert (app_core._token_role(admin), app_core._token_role(viewer)) == (None, "v")


def test_sentinel_ends_the_sessions_of_one_account(sso, monkeypatch):
    anna, ben = _sign_in(sso), _sign_in(sso, user="ben")
    revoke = _ticket(user="Anna", role=None, aud="sentinel-alert-revoke")
    assert sso.post("/api/sso/revoke", json={"ticket": revoke}).json() == {"ok": True}
    assert (app_core._token_role(anna), app_core._token_role(ben)) == (None, "a")
    assert sso.post("/api/sso/revoke", json={"ticket": revoke}).status_code == 401       # works once
    later = time.time() + 2                                                                  # a new account of that name
    monkeypatch.setattr(app_core.time, "time", lambda: later)
    assert app_core._token_role(app_core._make_token("a", sso_user="anna")) == "a"


def test_the_two_kinds_of_ticket_do_not_cross(sso):
    assert sso.post("/api/sso/revoke", json={"ticket": _ticket()}).status_code == 401
    assert "sa_token" not in sso.get("/sso", params={"ticket": _ticket(aud="sentinel-alert-revoke")}).cookies
    for junk in ({}, {"ticket": None}, {"ticket": 5}, {"ticket": "á.b.c"}):
        assert sso.post("/api/sso/revoke", json=junk).status_code == 401


def test_a_session_ends_with_single_sign_on(sso, monkeypatch):
    token = _sign_in(sso)
    monkeypatch.setattr(conf, "SSO_ENABLED", False)
    assert app_core._token_role(token) is None


def _signed(payload, prefix=""):
    return payload + "." + hmac.new(conf.AUTH_SECRET.encode(), (prefix + payload).encode(), hashlib.sha256).hexdigest()


def test_an_administrator_without_a_name_from_before_the_upgrade_is_refused():
    now = int(time.time())
    assert app_core._token_role(_signed(f"{now}.a.0123456789abcdef")) is None
    assert app_core._token_role(_signed(str(now))) is None
    assert app_core._token_role(app_core._make_token("a")) == "a"
    assert app_core._token_role(_signed(f"{now + 300 * 86400}.a.0123456789abcdef", "r3.")) is None      # from the future


def test_the_live_channel_ends_with_the_login(monkeypatch, db):
    from routes import live
    from starlette.websockets import WebSocketDisconnect
    monkeypatch.setattr(live, "RECHECK", 0.1)
    with TestClient(alert_app.app) as c:
        token = alert_app._make_token("a")
        c.cookies.set("sa_token", token)
        with c.websocket_connect("/ws/live") as ws:
            assert ws.receive_json()["type"] == "snapshot"
            time.sleep(0.3)
            app_core._revoke_token(token)
            with pytest.raises(WebSocketDisconnect) as e:
                ws.receive_json()
            assert e.value.code == 4401


def test_a_login_vouched_for_by_the_proxy_has_the_live_channel(monkeypatch, db):
    monkeypatch.setattr(conf, "AUTH_TRUST_PROXY_HEADER", "X-Forwarded-User")
    h = {"X-Forwarded-User": "anna"}
    with TestClient(alert_app.app, client=("127.0.0.1", 50000)) as c:
        assert c.get("/api/auth/status", headers=h).json()["role"] == "admin"
        with c.websocket_connect("/ws/live", headers=h) as ws:
            assert ws.receive_json()["type"] == "snapshot"


def test_a_token_with_other_letters_is_refused_not_an_error(monkeypatch, db):
    monkeypatch.setattr(conf, "AUTH_API_TOKEN", "secret")
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", "secret")
    with TestClient(alert_app.app) as c:
        assert c.get("/api/config", headers={"X-API-Token": "\u00e1".encode("latin-1")}).status_code == 401
        assert c.get("/api/mikrotik/blocked", headers={"X-Service-Token": "\u00e1".encode("latin-1")}).status_code == 401
        assert c.post("/api/webhook/%C3%A1", json={"msg": "x"}).status_code == 401


# ── 2FA of LDAP administrators ────────────────────────────────────────────

@pytest.fixture
def ldap(monkeypatch, db, tmp_path):
    secret = totp.generate_secret()
    monkeypatch.setattr(conf, "UI_SETTINGS_PATH", str(tmp_path / "ui.conf"))
    monkeypatch.setattr(conf, "LDAP_ENABLED", True)
    monkeypatch.setattr(conf, "LDAP_ADMINS", ["boss"])
    monkeypatch.setattr(conf, "LDAP_VIEWERS", ["reader"])
    monkeypatch.setattr(conf, "AUTH_TOTP_SECRET", secret)
    monkeypatch.setattr(conf, "AUTH_TOTP_LDAP", True)
    monkeypatch.setattr(ldapauth, "authenticate",
                        lambda u, p: (ldapauth._role_from_config(u) or ldapauth.ROLE_NONE) if p == "right" else None)
    with TestClient(alert_app.app) as c:
        yield c, secret


def _login(c, user, code=None):
    return c.post("/api/login", json={"username": user, "password": "right", **({"totp": code} if code else {})})


def test_an_ldap_administrator_needs_the_code(ldap):
    c, secret = ldap
    r = _login(c, "boss")
    assert r.status_code == 401 and r.json() == {"ok": False, "totp_required": True} and "sa_token" not in c.cookies
    assert _login(c, "boss", "000000x").status_code == 401 and "sa_token" not in c.cookies
    assert _login(c, "boss", totp._hotp(secret, int(time.time()) // 30)).json()["role"] == "admin"


def test_guessing_the_code_is_limited(ldap):
    assert [_login(ldap[0], "boss", "00000%dx" % i).status_code for i in range(7)][-1] == 429


def test_a_viewer_and_an_older_setup_sign_in_as_before(ldap, monkeypatch):
    c, _ = ldap
    assert _login(c, "reader").json()["role"] == "viewer"
    monkeypatch.setattr(conf, "AUTH_TOTP_LDAP", False)
    assert _login(c, "boss").json()["role"] == "admin"
    assert c.get("/api/2fa/status").json() == {"enabled": True, "ldap": False}


def test_a_role_given_meanwhile_does_not_go_around_the_code(ldap, monkeypatch):
    c, _ = ldap
    assert _login(c, "newcomer").status_code == 403
    monkeypatch.setattr(conf, "LDAP_ADMINS", ["newcomer"])
    assert c.get("/no-role", follow_redirects=False).headers["location"] == "/" and "sa_token" not in c.cookies


def test_two_factor_switched_on_now_covers_ldap(ldap, monkeypatch):
    c, _ = ldap
    monkeypatch.setattr(conf, "AUTH_TOTP_SECRET", "")
    monkeypatch.setattr(conf, "AUTH_TOTP_LDAP", False)
    c.cookies.set("sa_token", alert_app._make_token("a"))
    secret = c.post("/api/2fa/setup").json()["secret"]
    assert c.post("/api/2fa/enable", json={"code": totp._hotp(secret, int(time.time()) // 30)}).json()["ok"]
    assert conf.AUTH_TOTP_LDAP is True
    out = subprocess.run([os.sys.executable, "-c", "import conf; print(conf.AUTH_TOTP_LDAP is True, conf.AUTH_TOTP_SECRET)"],
                         env={"PATH": "/usr/bin:/bin", "SENTINEL_CONF": _conf_for(Path(conf.UI_SETTINGS_PATH))}, cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    assert out.split() == ["True", secret]


def _conf_for(ui):
    (ui.parent / "ui-settings.conf").write_text(ui.read_text())
    path = ui.parent / "a.conf"
    path.write_text(f"[paths]\ndata_dir = {ui.parent}\n")
    return str(path)


# ── Settings ──────────────────────────────────────────────────────────────

CONFIG = """# my notes
[auth]
username = admin
password = pw-1
secret = sign-1
totp_secret = totp-1
api_token = api-1
[sso]
enabled = true
secret = sso-1
    sso-more
[sentinel]
url = https://sentinel.example.org
token = agent-1
[mikrotik]
service_token: svc-1
ssh_key = /etc/sentinel/key
[alerts]
smtp_pass = mail-1
slack_webhook = https://hooks.example.org/hook-1
"""


@pytest.fixture
def config(tmp_path, monkeypatch, db):
    path = tmp_path / "a.conf"
    path.write_text(CONFIG)
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    with TestClient(alert_app.app) as c:
        c.cookies.set("sa_token", alert_app._make_token("a"))
        yield c, path


def test_the_exported_settings_carry_no_secret(config):
    text = config[0].get("/api/config/export").text
    for secret in ("pw-1", "sign-1", "totp-1", "api-1", "sso-1", "sso-more", "agent-1", "svc-1", "mail-1", "hook-1"):
        assert secret not in text, secret
    for kept in ("# my notes", "username = admin", "ssh_key = /etc/sentinel/key", "url = https://sentinel.example.org"):
        assert kept in text, kept
    import configparser
    configparser.ConfigParser().read_string(text)


def test_signing_keys_are_neither_shown_nor_changed(config):
    c, path = config
    full = c.get("/api/config/full").text
    assert "sign-1" not in full and "sso-1" not in full and "totp-1" not in full
    assert c.post("/api/config/update", json={"auth": {"Secret": "mine"}}).status_code == 400
    assert c.post("/api/config/update", json={"auth": {"username": "root"}}).json()["ok"]
    assert "sign-1" in path.read_text() and "username = root" in path.read_text()


def test_audit_rows_cannot_be_deleted(config, db):
    app_core._audit("192.0.2.5", "something", "")
    c = config[0]
    ids = [r["id"] for r in c.get("/api/db/audit_log").json()["rows"]]
    assert c.request("DELETE", "/api/db/audit_log", json=ids).status_code == 403
    assert [r["action"] for r in c.get("/api/db/audit_log").json()["rows"]] == ["something"]


# ── Installer ─────────────────────────────────────────────────────────────

def test_the_installer_writes_the_account_settings_where_they_are_read(tmp_path):
    text = (ROOT / "setup.sh").read_text()
    template = text[text.index("<< CONF\n") + 8:text.index("\nCONF\n")]
    values = {"AUTH_VIEWER_USER": "look", "AUTH_VIEWER_PASS": "pw", "AUTH_TRUST_HEADER": "X-User", "AUTH_RATE_LIMIT": "120"}
    path = tmp_path / "a.conf"
    numbers = r"(PORT|RETENTION|THRESHOLD|LAT|LON|_AUTO_BLOCK|AUTOBLOCK|ENABLED)$"
    path.write_text(re.sub(r"\$\{(\w+)\}", lambda m: values.get(m[1], "0" if re.search(numbers, m[1]) else ""), template))
    code = ("import conf; print(conf.AUTH_VIEWER_USERNAME, conf.AUTH_VIEWER_PASSWORD, conf.AUTH_TRUST_PROXY_HEADER, "
            "conf.API_RATE_LIMIT)")
    run = lambda: subprocess.run([os.sys.executable, "-c", code], env={"PATH": "/usr/bin:/bin", "SENTINEL_CONF": str(path)},
                                 cwd=ROOT, capture_output=True, text=True, check=True).stdout
    assert run().split() == ["look", "pw", "X-User", "120"]
    path.write_text("[ldap]\nviewer_username = look\napi_rate_limit = 0\n")
    assert "viewer_username belong(s) to [auth]" in run()


def test_the_installer_reads_values_of_an_existing_config(tmp_path):
    text = (ROOT / "setup.sh").read_text()
    func = text[text.index("conf_value() {"):text.index("# ── distro detection")]
    path = tmp_path / "a.conf"
    path.write_text("[mqtt]\nport = 1883\n[server]\nhost = 0.0.0.0\nport     = 5099\n[geoip]\n# key\nlicense_key = abc\n[x]\nport = 1\n")
    out = subprocess.run(["bash", "-c", f"CONF_FILE={path}\n{func}\nconf_value server port; conf_value geoip license_key; "
                                        "conf_value geoip port"], capture_output=True, text=True, check=True).stdout
    assert out == "5099\nabc\n"
    assert "/,/^" not in text, "an awk range that starts and ends on the section line reads nothing"


# ── The browser ───────────────────────────────────────────────────────────

@pytest.mark.skipif(not shutil.which("node"), reason="node is missing")
def test_the_periodic_refresh_does_not_count_bans_again():
    src = (ROOT / "static/js/02-devices.js").read_text()
    part = src[src.index("const _histKey"):src.index("\n}\n", src.index("function pushAttackHistory(")) + 3]
    js = """
    let _attackHistory = [], _ipCounts = new Map(), _knownBadIPs = new Set(), _histPaused = true;
    const _ATTACK_HIST_MAX_S = 86400;
    """ + part + """
    const ago = h => new Date(Date.now() - h * 3600e3).toISOString();
    const bans = [{ip: 'a', src_ip: 'a', timestamp: ago(1), protocol: 'fail2ban'},
                  {ip: 'b', src_ip: 'b', timestamp: ago(48), protocol: 'fail2ban'}];
    pushAttackHistory({type: 'ban', src_ip: 'a', ts: bans[0].timestamp, protocol: 'fail2ban'});   // came live
    for (let i = 0; i < 60; i++) pushNewBans(bans);
    pushNewBans([{ip: 'a', src_ip: 'a', timestamp: ago(0), protocol: 'fail2ban'}]);
    console.log(JSON.stringify([_attackHistory.length, [..._ipCounts]]));
    """
    out = json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
    assert out == [2, [["a", 2]]]
    assert "pushNewBans(bans)" in (ROOT / "static/js/03-core.js").read_text()


def test_an_ssh_session_without_a_client_is_browser_like(monkeypatch):
    """The trap records it like the banner mode does: a bare connection or HTTP can come from an innocent browser."""
    import sys
    import types
    recorded, done = [], []

    async def listen(host, port, key, cb):
        done.append(cb)
        return type("S", (), {})()
    fake = types.SimpleNamespace(configure=lambda *a: None, configure_maze=lambda *a: None, configure_gpu=lambda *a: None, maze_entry=lambda ip: "no",
                                 creds_entry=lambda u, p, c, client, n, g: f"ssh={client}{g}", listen=listen)
    monkeypatch.setitem(sys.modules, "ssh_trap", fake)

    async def record(*a, **k):
        recorded.append(a[4])

    async def start_server(*a, **k):
        return None
    monkeypatch.setattr(honeypot, "_record", record)
    monkeypatch.setattr(honeypot.asyncio, "start_server", start_server)

    async def run():
        await honeypot.start(asyncio.Queue(), ssh_capture=True)
        done[0](IP, "", "", [], "")
        done[0](IP, "", "", [], "SSH-2.0-x")
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    asyncio.run(run())
    assert recorded == ["browser-like", "ssh=SSH-2.0-x"]

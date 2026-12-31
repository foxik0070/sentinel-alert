"""The globe inside the phone application: a one-time ticket gives a short session that reads the globe and nothing else."""
import asyncio
import json
import os
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app
import app_core
import conf
import db_init
import mikrotik
import runtime
from tests.test_sso import SECRET, _ticket

GLOBE = "sentinel-alert-globe"
EVIL = "<img src=x onerror=alert(1)>"


@pytest.fixture
def client(monkeypatch, tmp_path):
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    monkeypatch.setattr(conf, "SSO_ENABLED", True)
    monkeypatch.setattr(conf, "SSO_SECRET", SECRET)
    import routes.auth
    routes.auth._sso_attempts.clear()
    db_init.init()
    return TestClient(app.app, follow_redirects=False)


def _sign_in(c, **kw):
    r = c.get("/sso/globe", params={"ticket": _ticket(aud=GLOBE, **kw), "look": "light", "lang": "cs"})
    assert r.status_code == 302
    return r


def test_ticket_opens_the_globe_once(client):
    t = _ticket(aud=GLOBE)
    r = client.get("/sso/globe", params={"ticket": t, "look": "light", "lang": "cs"})
    assert r.headers["location"] == "/embed/globe?look=light&lang=cs" and r.headers["cache-control"] == "no-store"
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "Path=/embed/globe" in cookie and "Max-Age=1800" in cookie and "sa_token" not in cookie
    page = client.get("/embed/globe?look=light&lang=cs")
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    again = TestClient(app.app, follow_redirects=False).get("/sso/globe", params={"ticket": t})
    assert again.status_code == 401 and "sa_globe=\"\"" in again.headers["set-cookie"]


def test_refused_tickets(client):
    old = int(time.time()) - 600
    for t in (_ticket(aud=GLOBE, secret="z" * 40), _ticket(aud=GLOBE, iat=old), _ticket(), _ticket(aud="sentinel-alert-revoke"), "x", ""):
        r = client.get("/sso/globe", params={"ticket": t})
        assert r.status_code == 401 and "sa_globe=\"\"" in r.headers["set-cookie"], t[:30]
    assert client.get("/embed/globe").status_code == 401
    codes = [client.get("/sso/globe", params={"ticket": "x"}).status_code for _ in range(8)]
    assert codes[-1] == 429


def test_a_globe_ticket_is_no_sign_in(client):
    assert client.get("/sso", params={"ticket": _ticket(aud=GLOBE)}).status_code == 401
    assert client.post("/api/sso/revoke", json={"ticket": _ticket(aud=GLOBE)}).status_code == 401


def test_look_language_and_target_come_from_a_list(client):
    r = client.get("/sso/globe", params={"ticket": _ticket(aud=GLOBE), "look": EVIL, "lang": "//evil.example.org"})
    assert r.headers["location"] == "/embed/globe?look=dark&lang=en"
    assert EVIL not in client.get("/embed/globe", params={"look": EVIL, "lang": EVIL}).text


def test_off_without_single_sign_on(client, monkeypatch):
    _sign_in(client)
    monkeypatch.setattr(conf, "SSO_ENABLED", False)
    assert client.get("/embed/globe").status_code == 401
    assert client.get("/sso/globe", params={"ticket": _ticket(aud=GLOBE)}).status_code == 401


def test_session_ends_with_time_and_with_the_account(client, monkeypatch):
    _sign_in(client)
    assert client.get("/embed/globe/state").status_code == 200
    now = time.time
    monkeypatch.setattr(app_core.time, "time", lambda: now() + app_core._GLOBE_TTL + 2)
    assert client.get("/embed/globe/state").status_code == 401
    monkeypatch.setattr(app_core.time, "time", now)
    assert client.post("/api/sso/revoke", json={"ticket": _ticket(aud="sentinel-alert-revoke", role="")}).status_code == 200
    assert client.get("/embed/globe/state").status_code == 401


def test_forged_session(client):
    good = app_core._make_globe_session("anna")
    ts, user, rnd, sig = good.split(".")
    for bad in (f"{int(ts) + 100}.{user}.{rnd}.{sig}", app_core._make_token("a"), app_core._make_norole("anna"), "a.b.c.d", "é.b.c.d", ""):
        r = TestClient(app.app).get("/embed/globe/state", headers={"Cookie": ("sa_globe=" + bad).encode()})
        assert r.status_code == 401, bad


def _routes(routes):
    """Every route; newer FastAPI keeps the routes of included routers inside one entry."""
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is None:
            yield route
        else:
            yield from _routes(inner.routes)


def test_the_session_opens_nothing_else(client, monkeypatch):
    """Every route of the application, asked with the globe session under every cookie name Alert knows."""
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", "t" * 40)
    token = app_core._make_globe_session("anna")
    jar = "; ".join(f"{n}={token}" for n in ("sa_globe", "sa_token", "sa_norole"))
    public = {"/api/login", "/api/logout", "/api/auth/status", "/healthz", "/", "/sw.js", "/manifest.webmanifest", "/no-role"}
    checked = 0
    for route in _routes(app.app.routes):
        path = getattr(route, "path", "")
        for method in getattr(route, "methods", None) or ():
            if method == "HEAD" or path in public or path.startswith(("/embed/", "/sso")):
                continue
            url = path.replace("{ip}", "192.0.2.1").replace("{name}", "summary")
            r = client.request(method, url, headers={"Cookie": jar}, json={} if method != "GET" else None)
            assert r.status_code in (401, 403, 404, 405, 422), (method, path, r.status_code)
            checked += 1
    assert checked > 90
    with pytest.raises(WebSocketDisconnect) as e:
        with client.websocket_connect("/ws/live", headers={"Cookie": jar}) as ws:
            ws.receive_json()
    assert e.value.code == 4401
    # and under /embed nothing changes anything
    for route in _routes(app.app.routes):
        if getattr(route, "path", "").startswith("/embed/") and hasattr(route, "methods"):
            assert route.methods <= {"GET", "HEAD"}, route.path


def _attack(ip="203.0.113.7", ts=None, **kw):
    row = {"ts": ts or time.strftime("%Y-%m-%dT%H:%M:%S"), "src_ip": ip, "dst_port": 22, "protocol": "ssh",
           "payload": "[login=root:tajne~heslo | cmd=id] ", "country": EVIL, "lat": 10.0, "lon": 20.0, "isp": "Example Net", **kw}
    import sqlite3
    conn = sqlite3.connect(app_core.DB_PATH)
    conn.execute("INSERT INTO attacks (%s) VALUES (%s)" % (",".join(row), ",".join("?" * len(row))), list(row.values()))
    conn.commit()
    conn.close()


def test_state_says_only_what_the_globe_needs(client, monkeypatch):
    _attack()
    monkeypatch.setattr(mikrotik, "current", lambda: {"connected": True, "lists": [
        {"list": "blocked_ips", "address": "203.0.113.7", "creation_time": "2026-12-27 10:00:00", "comment": "Karel asked", "timeout": ""},
        {"list": "blocked_ips", "address": "198.51.100.9", "creation_time": "2026-12-27 10:00:00", "comment": "", "timeout": ""}]})
    monkeypatch.setattr(app_core, "HOME_IP", "192.0.2.99")
    monkeypatch.setattr(app_core, "HOME_LAT", 50.12345)
    _sign_in(client)
    d = client.get("/embed/globe/state").json()
    assert d["blocked"] == {"203.0.113.7": {"since": "2026-12-27 10:00:00", "comment": ""}}
    assert d["home_lat"] == 50.1 and "192.0.2.99" not in json.dumps(d)
    assert client.get("/embed/globe/places?hours=168").json()["places"][0]["ips"] == ["203.0.113.7"]


def test_live_channel_has_no_payload_and_no_logs(client):
    _attack()
    app_core._proxy_attack_history.append({"type": "attack", "src_ip": "203.0.113.8", "lat": 1, "lon": 1, "domain": "inner.example.org"})
    try:
        with pytest.raises(WebSocketDisconnect) as e:
            with client.websocket_connect("/embed/globe/live") as ws:
                ws.receive_json()
        assert e.value.code == 4401
        _sign_in(client)
        cookie = {"Cookie": "sa_globe=" + client.cookies.get("sa_globe")}
        with client.websocket_connect("/embed/globe/live", headers=cookie) as ws:
            m = ws.receive_json()
        with pytest.raises(WebSocketDisconnect) as e:
            with client.websocket_connect("/embed/globe/live", headers={**cookie, "Origin": "http://other.example.org"}) as ws:
                ws.receive_json()
        assert e.value.code == 4403
    finally:
        app_core._proxy_attack_history.clear()
    assert m["attacks"][0]["src_ip"] == "203.0.113.7" and "logs" not in m
    assert "tajne~heslo" not in json.dumps(m) and "inner.example.org" not in json.dumps(m)


def test_new_events_are_cut_for_the_globe(monkeypatch):
    sent = {}
    monkeypatch.setattr(runtime, "_deliver", lambda ws, ev: sent.setdefault(ws, []).append(ev))
    monkeypatch.setattr(runtime, "_clients", {"globe", "web"})
    monkeypatch.setattr(runtime, "_clients_auth", {"web"})

    async def run():
        queue = asyncio.Queue()
        monkeypatch.setattr(runtime, "_broadcast_queue", queue)
        queue.put_nowait({"type": "attack", "src_ip": "203.0.113.7", "payload": "p", "creds": "login=a:b", "source": "demo", "lat": 1})
        queue.put_nowait({"type": "log", "msg": "inner"})
        task = asyncio.create_task(runtime._broadcast_events())
        await asyncio.sleep(0.05)
        task.cancel()
    asyncio.run(run())
    assert [e["type"] for e in sent["web"]] == ["attack", "log"] and sent["web"][0]["creds"]
    assert sent["globe"] == [{"type": "attack", "src_ip": "203.0.113.7", "source": "demo", "lat": 1}]


def test_page_is_the_globe_of_the_web(client):
    _sign_in(client)
    page = client.get("/embed/globe?look=light&lang=cs").text
    for must in ('id="globe-viz"', 'id="attack-card"', 'id="globe-legend"', 'id="country-modal"', 'data-lang="cs"', 'data-look="light"',
                 f'/static/js/embed.js?v={conf.VERSION}'):
        assert must in page, must
    for never in ("__", "login-pass", "settings-modal", "02-devices.js", "11-ux.js", "chart.umd", "tab-bar"):
        assert never not in page, never
    csp = client.get("/embed/globe").headers["content-security-policy"]
    assert "script-src 'self';" in csp and "frame-ancestors 'self'" in csp
    assert client.get("/embed/globe/address?ip=192.0.2.7").status_code == 204
    ended = client.get("/embed/globe/ended?lang=cs")
    assert ended.status_code == 401 and "__" not in ended.text


def test_names_the_globe_needs_are_there():
    """01-globe.js runs with embed.js in place of the files of the web: what it calls must exist or be asked for with typeof."""
    static = os.path.join(app_core.STATIC_DIR, "js")
    embed = open(os.path.join(static, "embed.js"), encoding="utf-8").read()
    for name in ("_activeTab", "_isAuthenticated", "_attackHistory", "_ipCounts", "_attackHistFilter", "setProtoFilter"):
        assert name in embed
    assert "innerHTML" not in embed

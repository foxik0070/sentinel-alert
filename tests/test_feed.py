"""Public blocklist feed: addresses from the honeypot for named recipients, token only, metadata only."""
import csv
import io
import sqlite3

import pytest
from fastapi.testclient import TestClient

import feed

SECRET = "hunter2-do-not-leak"


def _rows():
    # (ts, src_ip, dst_port, protocol, country, isp)
    return [
        {"ts": "2026-12-10T10:00:00", "src_ip": "203.0.113.5", "dst_port": 2222, "protocol": "ssh", "country": "XX", "isp": "Example Net"},
        {"ts": "2026-12-11T10:00:00", "src_ip": "203.0.113.5", "dst_port": 2222, "protocol": "ssh", "country": "XX", "isp": "Example Net"},
        {"ts": "2026-12-12T10:00:00", "src_ip": "203.0.113.5", "dst_port": 8080, "protocol": "http", "country": "XX", "isp": "Example Net"},
        {"ts": "2026-12-12T11:00:00", "src_ip": "198.51.100.7", "dst_port": 23, "protocol": "telnet", "country": "YY", "isp": ""},
        {"ts": "2026-12-12T12:00:00", "src_ip": "198.51.100.8", "dst_port": 6379, "protocol": "redis", "country": "YY", "isp": "=evil()"},
        {"ts": "2026-12-12T12:01:00", "src_ip": "198.51.100.8", "dst_port": 3306, "protocol": "mysql", "country": "YY", "isp": "=evil()"},
        {"ts": "2026-12-12T13:00:00", "src_ip": "192.168.1.10", "dst_port": 2222, "protocol": "ssh", "country": "", "isp": ""},
        {"ts": "2026-12-12T13:00:00", "src_ip": "203.0.113.99", "dst_port": 2222, "protocol": "ssh", "country": "", "isp": ""},
    ]


def _build(**kw):
    args = {"min_hits": 3, "min_services": 2}
    args.update(kw)
    return feed.build(_rows(), is_public=lambda ip: not ip.startswith("192.168."),
                      ignored=lambda ip: ip == "203.0.113.99", **args)


def test_build_keeps_only_public_not_whitelisted_and_frequent():
    ips = {e["ip"]: e for e in _build()}
    assert set(ips) == {"203.0.113.5", "198.51.100.8"}        # 192.168.* private, .99 whitelisted, .7 only one hit
    a = ips["203.0.113.5"]
    assert a["hits"] == 3 and a["services"] == ["http", "ssh"] and a["ports"] == [2222, 8080]
    assert a["first_seen"] == "2026-12-10T10:00:00" and a["last_seen"] == "2026-12-12T10:00:00"
    assert a["country"] == "XX" and a["isp"] == "Example Net"


def test_two_services_are_enough_and_score_orders():
    out = _build()
    assert out[0]["ip"] == "203.0.113.5"                      # 3 hits, 2 services = 13 beats 2 hits, 2 services = 12
    assert [e["score"] for e in out] == sorted((e["score"] for e in out), reverse=True)


def test_min_hits_and_service_filter():
    assert {e["ip"] for e in _build(min_hits=1, min_services=9)} == {"203.0.113.5", "198.51.100.7", "198.51.100.8"}
    assert {e["ip"] for e in _build(min_hits=1, min_services=9, service="telnet")} == {"198.51.100.7"}


def test_no_payload_or_other_secrets_in_entries():
    for e in _build(min_hits=1, min_services=9):
        assert set(e) == {"ip", "hits", "services", "ports", "country", "isp", "first_seen", "last_seen", "score"}


def test_renderers():
    out = _build()
    assert feed.to_txt(out) == "203.0.113.5\n198.51.100.8\n"
    f2b = feed.to_fail2ban(out)
    assert f2b.startswith("#") and "203.0.113.5\n" in f2b and "198.51.100.8\n" in f2b
    rows = list(csv.reader(io.StringIO(feed.to_csv(out))))
    assert rows[0] == ["ip", "score", "hits", "first_seen", "last_seen", "services", "ports", "country", "isp"]
    assert "'=evil()" in feed.to_csv(out) and "\n=evil" not in feed.to_csv(out)    # formula neutralised
    assert feed.to_json(out)["count"] == 2


# ── tokens ────────────────────────────────────────────────────────────────

@pytest.fixture
def db(tmp_path):
    p = str(tmp_path / "alerts.db")
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts DATETIME, src_ip TEXT, dst_port INTEGER, "
              "protocol TEXT, payload TEXT, country TEXT, lat REAL, lon REAL, isp TEXT)")
    for r in _rows():
        c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country, lat, lon, isp) VALUES (?,?,?,?,?,?,?,?,?)",
                  (r["ts"], r["src_ip"], r["dst_port"], r["protocol"], "[login=root:" + SECRET + "]", r["country"], 0, 0, r["isp"]))
    c.commit()
    c.close()
    return p


def test_token_is_stored_only_as_hash_and_revocable(db):
    c = sqlite3.connect(db)
    tid, token = feed.new_token(c, "Alice", "for the club")
    assert token.startswith("sfd_") and len(token) > 30
    stored = c.execute("SELECT * FROM feed_tokens").fetchall()
    assert token not in repr(stored)                             # only the hash is stored
    assert feed.check(c, token)["id"] == tid
    assert feed.check(c, token + "x") is None and feed.check(c, "") is None and feed.check(c, None) is None
    listed = feed.list_tokens(c)
    assert listed[0]["name"] == "Alice" and "token_hash" not in listed[0] and "token" not in listed[0]
    assert feed.revoke(c, tid) is True and feed.check(c, token) is None
    assert feed.revoke(c, 999) is False


# ── routes ────────────────────────────────────────────────────────────────

@pytest.fixture
def env(db, monkeypatch):
    import app as _app
    import app_core
    import conf
    from routes import feed as rfeed
    monkeypatch.setattr(app_core, "DB_PATH", db)
    monkeypatch.setattr(conf, "FEED_ENABLED", True)
    monkeypatch.setattr(conf, "FEED_MIN_HITS", 3)
    monkeypatch.setattr(conf, "FEED_MIN_SERVICES", 2)
    monkeypatch.setattr(conf, "FEED_TTL_DAYS", 36500)
    monkeypatch.setattr(conf, "FEED_RATE_PER_MIN", 100)
    monkeypatch.setattr(conf, "FEED_CACHE_SECONDS", 0)
    monkeypatch.setattr(rfeed, "_is_public_ip", lambda ip: not ip.startswith("192.168."))
    monkeypatch.setattr(rfeed, "_auto_block_ignored", lambda ip: ip == "203.0.113.99")
    feed.reset_state()
    audit = []
    monkeypatch.setattr(rfeed, "_audit", lambda ip, action, detail="": audit.append((action, detail)))
    c = sqlite3.connect(db)
    _, token = feed.new_token(c, "Bob", "")
    c.close()
    return TestClient(_app.app), token, audit, rfeed


def test_disabled_is_404_and_needs_token(env, monkeypatch):
    client, token, _, _ = env
    import conf
    monkeypatch.setattr(conf, "FEED_ENABLED", False)
    assert client.get("/feed/blocklist.txt", headers={"Authorization": "Bearer " + token}).status_code == 404
    monkeypatch.setattr(conf, "FEED_ENABLED", True)
    assert client.get("/feed/blocklist.txt").status_code == 401
    assert client.get("/feed/blocklist.txt", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.get("/feed/blocklist.txt?token=nope").status_code == 401


def test_bearer_and_query_token_and_formats(env):
    client, token, audit, _ = env
    h = {"Authorization": "Bearer " + token}
    r = client.get("/feed/blocklist.txt", headers=h)
    assert r.status_code == 200 and r.text == "203.0.113.5\n198.51.100.8\n"
    assert r.headers["content-type"].startswith("text/plain")
    assert client.get("/feed/blocklist.txt?token=" + token).text == r.text
    assert client.get("/feed/blocklist.json", headers=h).json()["count"] == 2
    assert client.get("/feed/blocklist.csv", headers=h).headers["content-type"].startswith("text/csv")
    assert client.get("/feed/fail2ban.txt", headers=h).text.startswith("#")
    assert [a for a in audit if a[0] == "feed_download"]          # each download is audited
    assert token not in repr(audit)                               # the token itself never reaches the audit log


def test_payload_never_leaves(env):
    client, token, _, _ = env
    for path in ("blocklist.txt", "blocklist.csv", "blocklist.json", "fail2ban.txt"):
        assert SECRET not in client.get("/feed/" + path + "?min_hits=1", headers={"Authorization": "Bearer " + token}).text


def test_filters_from_the_query(env):
    client, token, _, _ = env
    h = {"Authorization": "Bearer " + token}
    assert client.get("/feed/blocklist.txt?min_hits=1&service=telnet", headers=h).text == "198.51.100.7\n"
    assert client.get("/feed/blocklist.txt?min_hits=zzz", headers=h).status_code == 400


def test_etag_gives_304(env):
    client, token, _, _ = env
    h = {"Authorization": "Bearer " + token}
    r = client.get("/feed/blocklist.txt", headers=h)
    assert r.headers["etag"]
    r2 = client.get("/feed/blocklist.txt", headers=dict(h, **{"If-None-Match": r.headers["etag"]}))
    assert r2.status_code == 304


def test_rate_limit_per_token(env, monkeypatch):
    client, token, _, _ = env
    import conf
    monkeypatch.setattr(conf, "FEED_RATE_PER_MIN", 2)
    h = {"Authorization": "Bearer " + token}
    assert client.get("/feed/blocklist.txt", headers=h).status_code == 200
    assert client.get("/feed/blocklist.txt", headers=h).status_code == 200
    r = client.get("/feed/blocklist.txt", headers=h)
    assert r.status_code == 429 and r.headers.get("retry-after")


def test_revoked_token_stops_working_and_failures_are_audited(env, db):
    client, token, audit, _ = env
    c = sqlite3.connect(db)
    feed.revoke(c, feed.check(c, token)["id"])
    c.close()
    assert client.get("/feed/blocklist.txt", headers={"Authorization": "Bearer " + token}).status_code == 401
    assert [a for a in audit if a[0] == "feed_auth_fail"]


def test_admin_api(env, monkeypatch):
    client, _, _, rfeed = env
    assert client.get("/api/feed/tokens").status_code == 401
    assert client.post("/api/feed/tokens", json={"name": "X"}).status_code == 401
    assert client.delete("/api/feed/tokens/1").status_code == 401
    monkeypatch.setattr(rfeed, "_is_authed", lambda r, **kw: True)
    made = client.post("/api/feed/tokens", json={"name": "Carol", "note": "test"}).json()
    assert made["token"].startswith("sfd_") and made["id"]
    assert client.post("/api/feed/tokens", json={"name": ""}).status_code == 400
    names = {t["name"] for t in client.get("/api/feed/tokens").json()["tokens"]}
    assert {"Bob", "Carol"} <= names
    assert made["token"] not in client.get("/api/feed/tokens").text      # shown only once
    assert client.delete(f"/api/feed/tokens/{made['id']}").json() == {"ok": True}
    assert client.delete("/api/feed/tokens/9999").status_code == 404
    assert client.get("/feed/blocklist.txt", headers={"Authorization": "Bearer " + made["token"]}).status_code == 401

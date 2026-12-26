"""The router fetches its blocklist itself (/feed/router): own token scope, version, pages, END marker, ack."""
import json
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

import blocks
import feed


@pytest.fixture
def env(tmp_path, monkeypatch):
    import app as _app
    import app_core
    import conf
    from routes import feed as rfeed
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app_core, "DB_PATH", db)
    monkeypatch.setattr(blocks, "DB_PATH", db)
    monkeypatch.setattr(conf, "FEED_ROUTER", True)
    monkeypatch.setattr(conf, "FEED_ENABLED", False)
    monkeypatch.setattr(rfeed, "_is_public_ip", lambda ip: not ip.startswith("192.168."))
    monkeypatch.setattr(rfeed, "_auto_block_ignored", lambda ip: ip == "203.0.113.99")
    audit = []
    monkeypatch.setattr(rfeed, "_audit", lambda ip, action, detail="": audit.append((action, detail)))
    monkeypatch.setattr(rfeed, "_snapshots", {})
    feed.reset_state()
    c = sqlite3.connect(db)
    _, router = feed.new_token(c, "gw", "", "router")
    _, reader = feed.new_token(c, "Bob", "")
    c.close()
    return TestClient(_app.app), {"Authorization": "Bearer " + router}, router, {"Authorization": "Bearer " + reader}, db


def test_disabled_by_default(env, monkeypatch):
    import conf
    client, h = env[0], env[1]
    monkeypatch.setattr(conf, "FEED_ROUTER", False)
    for path in ("/feed/router", "/feed/router/version", "/feed/router/ack?v=0-1&n=0"):
        assert client.get(path, headers=h).status_code == 404
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "conf.py").read_text()
    assert '_s("feed", "router", "")' in src


def test_the_token_scopes_do_not_cross(env, monkeypatch):
    import conf
    client, h, token, reader, _ = env
    monkeypatch.setattr(conf, "FEED_ENABLED", True)
    assert client.get("/feed/router/version", headers=reader).status_code == 401
    assert client.get("/feed/router", headers=reader).status_code == 401
    assert client.get("/feed/blocklist.txt", headers=h).status_code == 401
    assert client.get("/feed/router/version?token=" + token).status_code == 401      # header only
    assert client.get("/feed/router/version", headers=h).status_code == 200


def test_pages_version_and_end_marker(env):
    client, h = env[0], env[1]
    now = time.time()
    blocks.record(["203.0.113.5"], "c", 3600)
    blocks.record(["203.0.113.6"], "c", 0)                       # permanent
    blocks.record(["203.0.113.7"], "c", 30 * 86400)
    blocks.record(["203.0.113.99", "192.168.1.5", "2001:db8::1"], "c", 3600)   # whitelisted, private, IPv6
    blocks.record(["203.0.113.8"], "c", -5)                      # expired
    v = client.get("/feed/router/version", headers=h).text
    assert v == f"{blocks.rev()}-{int(now // 3600)}" or v == f"{blocks.rev()}-{int(now // 3600) + 1}"
    r = client.get("/feed/router?page=1", headers=h)
    assert r.headers["cache-control"] == "no-store"
    lines = r.text.split("\n")
    assert lines[0] == f"SAB1 {v} 1" and lines[-1] == "END 3"    # no trailing newline
    got = {l.split()[0]: int(l.split()[1]) for l in lines[1:-1]}
    assert set(got) == {"203.0.113.5", "203.0.113.6", "203.0.113.7"}
    assert 3590 <= got["203.0.113.5"] <= 3600 and got["203.0.113.6"] == 604800 and got["203.0.113.7"] == 604800
    assert client.get("/feed/router?page=2", headers=h).text.split("\n")[-1] == "END 0"
    assert client.get("/feed/router?page=x", headers=h).status_code == 400


def test_unblock_changes_the_version_and_the_list(env):
    client, h = env[0], env[1]
    blocks.record(["203.0.113.5"], "c", 3600)
    v = client.get("/feed/router/version", headers=h).text
    blocks.forget(["203.0.113.5"])
    assert client.get("/feed/router/version", headers=h).text != v
    assert client.get("/feed/router", headers=h).text.endswith("END 0")


def test_the_pages_of_one_version_stay_consistent(env, monkeypatch):
    from routes import feed as rfeed
    client, h = env[0], env[1]
    monkeypatch.setattr(rfeed, "PAGE", 2)
    blocks.record([f"203.0.113.{i}" for i in range(1, 6)], "c", 3600)
    v = client.get("/feed/router/version", headers=h).text
    first = client.get(f"/feed/router?page=1&v={v}", headers=h).text.split("\n")
    assert first[0] == f"SAB1 {v} 3" and first[-1] == "END 2"
    blocks.record(["203.0.113.200"], "c", 3600)                   # a new block between two pages
    assert client.get(f"/feed/router?page=3&v={v}", headers=h).text.split("\n")[0] == f"SAB1 {v} 3"


def test_ack_is_remembered_and_validated(env, monkeypatch):
    from routes import feed as rfeed
    client, h, _, _, db = env
    v = client.get("/feed/router/version", headers=h).text
    assert client.get(f"/feed/router/ack?v={v}&n=0", headers=h).status_code == 200
    assert client.get("/feed/router/ack?v=abc&n=1", headers=h).status_code == 400
    assert client.get(f"/feed/router/ack?v={v}&n=-1", headers=h).status_code == 400
    monkeypatch.setattr(rfeed, "_is_authed", lambda r, **kw: True)
    tokens = {t["name"]: t for t in client.get("/api/feed/tokens").json()["tokens"]}
    assert tokens["gw"]["scope"] == "router" and tokens["gw"]["ack"]["v"] == v and tokens["gw"]["last_used"]
    assert tokens["Bob"]["scope"] == "list" and tokens["Bob"]["ack"] is None
    made = client.post("/api/feed/tokens", json={"name": "gw2", "scope": "router"}).json()
    assert made["token"].startswith("sfr_")
    assert client.post("/api/feed/tokens", json={"name": "x", "scope": "admin"}).status_code == 400


def test_failures_are_audited_and_successful_polls_are_not(env):
    from routes import feed as rfeed
    client, h = env[0], env[1]
    audit = []
    rfeed._audit = lambda ip, action, detail="": audit.append(action)        # restored by the fixture's monkeypatch
    client.get("/feed/router/version", headers=h)
    assert not audit
    client.get("/feed/router/version")
    assert audit == ["feed_auth_fail"]


def test_an_old_token_table_gets_the_scope_column(tmp_path):
    c = sqlite3.connect(str(tmp_path / "old.db"))
    c.execute("CREATE TABLE feed_tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, note TEXT, token_hash TEXT UNIQUE, "
              "created TEXT, revoked TEXT, last_used TEXT, downloads INTEGER DEFAULT 0)")
    c.execute("INSERT INTO feed_tokens (name, token_hash) VALUES ('old', ?)", (feed._hash("sfd_old"),))
    assert feed.check(c, "sfd_old")["name"] == "old"
    assert feed.check(c, "sfd_old", "router") is None

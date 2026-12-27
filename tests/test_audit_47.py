"""Findings of the second audit: HTML in the database viewer, parallel logins, SSH trap memory, request size,
audit log noise."""
import asyncio
import pathlib
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

import app as _app
import app_core
import routes.auth as auth

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def slow_ldap(monkeypatch):
    def check(user, password):
        time.sleep(0.1)
        return None
    monkeypatch.setattr(auth.ldapauth, "authenticate", check)


@pytest.fixture
def addresses(monkeypatch):
    """The client address is taken from a test header, so that one test can come from many addresses."""
    monkeypatch.setattr(auth, "_client_ip", lambda r: r.headers.get("x-test-ip", "192.0.2.1"))


def _guess(client, user, ip="192.0.2.1"):
    return client.post("/api/login", json={"username": user, "password": "no"}, headers={"x-test-ip": ip}).status_code


def test_parallel_logins_do_not_pass_the_limit(slow_ldap, addresses):
    with TestClient(_app.app) as k, ThreadPoolExecutor(20) as pool:
        codes = list(pool.map(lambda i: _guess(k, "victim"), range(20)))
    assert codes.count(401) == 5 and codes.count(429) == 15


def test_one_account_is_limited_across_addresses(slow_ldap, addresses):
    with TestClient(_app.app) as k:
        codes = [_guess(k, "Victim " if i % 2 else "victim", f"198.51.100.{i}") for i in range(auth.MAX_PER_USER + 3)]
        assert codes == [401] * auth.MAX_PER_USER + [429] * 3
        assert _guess(k, "somebody", "203.0.113.1") == 401


def test_all_logins_together_are_limited(slow_ldap, addresses, monkeypatch):
    monkeypatch.setattr(auth, "MAX_ALL", 8)
    with TestClient(_app.app) as k:
        codes = [_guess(k, f"user{i}", f"198.51.100.{i}") for i in range(10)]
    assert codes == [401] * 8 + [429] * 2


def test_the_emergency_account_is_not_locked_by_other_addresses(slow_ldap, addresses, monkeypatch):
    monkeypatch.setattr(auth, "MAX_ALL", 3)
    with TestClient(_app.app) as k:
        for i in range(4):
            _guess(k, "admin", f"198.51.100.{i}")
        monkeypatch.setattr(auth, "_direct_from_localhost", lambda r: True)
        assert _guess(k, "admin", "127.0.0.1") == 401


def test_successful_logins_do_not_use_up_the_limit(addresses, monkeypatch):
    monkeypatch.setattr(auth.ldapauth, "authenticate", lambda u, p: auth.ldapauth.ROLE_ADMIN)
    monkeypatch.setattr(auth, "MAX_ALL", 3)
    with TestClient(_app.app) as k:
        assert [_guess(k, "admin") for _ in range(10)] == [200] * 10


# ── request size ──────────────────────────────────────────────────────────────
def _json_of(size):
    return b'{"username":"' + b"a" * size + b'","password":"x"}'


def test_large_anonymous_body_is_refused():
    with TestClient(_app.app) as k:
        h = {"content-type": "application/json"}
        assert k.post("/api/login", content=_json_of(2 << 20), headers=h).status_code == 413
        assert k.post("/api/webhook/wrong", content=_json_of(2 << 20), headers=h).status_code == 413
        # without Content-Length (chunked)
        chunks = (b"a" * 65536 for _ in range(40))
        assert k.post("/api/login", content=chunks, headers=h).status_code == 413
        assert k.post("/api/login", content=_json_of(100), headers=h).status_code in (401, 429)


def test_logged_in_users_may_send_more():
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("a"))
        r = k.post("/api/db/attacks/restore", json=["x" * (3 << 20)])
        assert r.status_code == 200 and r.json() == {"restored": 0}
        big = k.post("/api/db/attacks/restore", content=b'["' + b"a" * (17 << 20) + b'"]',
                     headers={"content-type": "application/json"})
        assert big.status_code == 413


# ── audit log ─────────────────────────────────────────────────────────────────
@pytest.fixture
def audit_db(tmp_path, monkeypatch):
    path = str(tmp_path / "audit.db")
    monkeypatch.setattr(app_core, "DB_PATH", path)
    app_core._noise.clear()

    def rows():
        with sqlite3.connect(path) as c:
            return c.execute("SELECT ip, action, detail FROM audit_log ORDER BY id").fetchall()
    rows.path = path
    return rows


def test_repeated_anonymous_noise_is_one_row(audit_db):
    for i in range(300):
        app_core._audit("192.0.2.7", "feed_auth_fail", "/feed/router")
    app_core._audit("192.0.2.7", "login_fail", "root")
    app_core._audit("192.0.2.7", "login_fail", "admin")
    assert audit_db() == [("192.0.2.7", "feed_auth_fail", "/feed/router (×300)"),
                          ("192.0.2.7", "login_fail", "root (×2)")]


def test_real_actions_are_never_merged(audit_db):
    for _ in range(3):
        app_core._audit("192.0.2.7", "mikrotik_block", "8.8.8.8")
    assert len(audit_db()) == 3


def test_noise_from_many_addresses_is_capped_and_real_rows_stay(audit_db, monkeypatch):
    monkeypatch.setattr(app_core, "NOISE_MAX_ROWS", 50)
    app_core._audit("192.0.2.7", "config_update", "x")
    for i in range(400):
        app_core._audit(f"2001:db8::{i:x}", "login_fail", "root")
    rows = audit_db()
    assert rows[0][1] == "config_update"
    assert len(rows) <= 1 + 50 + app_core.NOISE_PRUNE_EVERY


def test_old_noise_is_dropped_old_actions_stay(audit_db):
    app_core._audit("192.0.2.7", "config_update", "x")
    app_core._audit("192.0.2.7", "login_fail", "root")
    with sqlite3.connect(audit_db.path) as c:
        c.execute("UPDATE audit_log SET ts='2000-01-01T00:00:00'")
        app_core._prune_audit_noise(c, 90)
    assert [r[1] for r in audit_db()] == ["config_update"]


# ── SSH trap ──────────────────────────────────────────────────────────────────
def test_ssh_trap_limits_sessions_per_connection_and_window(tmp_path):
    asyncssh = pytest.importorskip("asyncssh")
    import ssh_trap

    async def run():
        srv = await ssh_trap.listen("127.0.0.1", 0, str(tmp_path / "k"), on_session=lambda **kw: None)
        port = srv.sockets[0].getsockname()[1]
        async with asyncssh.connect("127.0.0.1", port, username="a", password="b", known_hosts=None,
                                    config=None, client_keys=None) as c:
            procs = [await c.create_process() for _ in range(ssh_trap.MAX_SESSIONS)]
            assert procs[0].channel._send_window <= ssh_trap.WINDOW
            with pytest.raises(asyncssh.ChannelOpenError):
                await c.create_process()
            for p in procs:
                p.close()
        srv.close()
        await srv.wait_closed()

    asyncio.run(run())


def test_ssh_trap_waits_for_a_client_that_does_not_read(tmp_path, monkeypatch):
    asyncssh = pytest.importorskip("asyncssh")
    import ssh_trap
    sessions = []
    handle = ssh_trap._handle

    async def watched(process):
        sessions.append(process)
        await handle(process)

    monkeypatch.setattr(ssh_trap, "_handle", watched)

    async def run():
        srv = await ssh_trap.listen("127.0.0.1", 0, str(tmp_path / "k"), on_session=lambda **kw: None)
        port = srv.sockets[0].getsockname()[1]
        async with asyncssh.connect("127.0.0.1", port, username="a", password="b", known_hosts=None,
                                    config=None, client_keys=None) as c:
            chan, _ = await c.create_session(asyncssh.SSHClientSession, encoding=None, window=1024)
            chan.pause_reading()
            chan.write(b"x\n" * 100000)
            await asyncio.sleep(6)
            unsent = sessions[0].channel.get_write_buffer_size()
            chan.abort()
        srv.close()
        await srv.wait_closed()
        return unsent

    # answers nobody reads are not piled up: the server stops taking input
    assert asyncio.run(run()) < 100000

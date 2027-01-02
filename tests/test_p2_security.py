"""Write actions for administrators only, refused addresses, MQTT over TLS, sizes of downloads, 2FA setup expiry,
fail2ban jail names, sessions, sign-in warnings, permissions of secret files, audit of changes."""
import socket
import ssl
import time

import pytest
from fastapi.testclient import TestClient

import alerts
import app as app_module
import collector
import conf
import mqtt_pub
import netguard
import routes.auth as auth
import routes.services
import threatintel


@pytest.fixture
def client(tmp_path, monkeypatch):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app_module, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "services.json"))
    db_init.init()
    with TestClient(app_module.app) as c:
        yield c


import service_checks  # noqa: E402


def _as(client, role):
    client.cookies.set(app_module._AUTH_COOKIE, app_module._make_token(role))
    return client


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/watchlist", {"ip": "192.0.2.1"}), ("DELETE", "/api/watchlist/192.0.2.1", None),
    ("POST", "/api/fail2ban/unban", {"host": "a", "jail": "b", "ip": "192.0.2.1"}),
    ("POST", "/api/geoblock/apply", {"countries": ["X"]}), ("DELETE", "/api/device/aa:bb", None),
    ("GET", "/api/sessions", None)])
def test_a_viewer_is_refused(client, method, path, body):
    assert _as(client, "v").request(method, path, json=body).status_code in (401, 403)


@pytest.mark.parametrize("host,no", [("169.254.169.254", True), ("fe80::1", True), ("::ffff:169.254.169.254", True),
                                     ("192.0.2.1", False), ("127.0.0.1", False)])
def test_metadata_addresses(host, no):
    assert netguard.forbidden(host) is no


def test_a_service_or_webhook_cannot_call_them(client, monkeypatch):
    r = _as(client, "a").post("/api/services", json={"type": "http", "target": "http://169.254.169.254/latest"})
    assert r.status_code == 400
    monkeypatch.setitem(alerts._cfg, "slack_webhook", "http://169.254.169.254/x")
    assert alerts._notify_sync("t", "m")["slack"]["ok"] is False


def test_mqtt_over_tls_checks_the_certificate(monkeypatch):
    srv = socket.create_server(("127.0.0.1", 0))
    wrapped = []
    real = ssl.SSLContext.wrap_socket

    def wrap(self, sock, **kw):
        wrapped.append((self.verify_mode, self.check_hostname))
        sock.settimeout(0.2)
        return real(self, sock, **kw)

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", wrap)
    mqtt_pub.configure("127.0.0.1", srv.getsockname()[1], tls=True)
    try:
        mqtt_pub._publish_sync({"a": 1})          # the "broker" never answers: nothing is sent in plain text
    finally:
        mqtt_pub.configure()
        srv.close()
    assert wrapped == [(ssl.CERT_REQUIRED, True)]


def test_a_too_large_list_is_refused():
    class R:
        def read(self, n):
            return b"x" * n

    with pytest.raises(ValueError):
        threatintel._read(R(), 1024 * 1024)


def test_an_unconfirmed_2fa_setup_expires(client, monkeypatch):
    monkeypatch.setattr(conf, "AUTH_TOTP_SECRET", "")
    monkeypatch.setitem(auth._pending_totp, conf.AUTH_USERNAME, ("ABC", time.monotonic() - auth.PENDING_TOTP_TTL - 1))
    r = _as(client, "a").post("/api/2fa/enable", json={"code": "000000"})
    assert r.status_code == 400 and conf.AUTH_USERNAME not in auth._pending_totp


def test_jail_names_are_checked(monkeypatch):
    asked = []

    def ssh(host, cmd, timeout=6):
        asked.append(cmd)
        return True, "Jail list: sshd, x; rm -rf /, $(id)\n"

    monkeypatch.setattr(collector, "_ssh", ssh)
    assert [j["name"] for j in collector.fail2ban_jails("h")["jails"]] == ["sshd"]
    assert asked == ["fail2ban-client status", "fail2ban-client status sshd"]


def test_sessions_are_listed_and_ended(client):
    import app_core
    mine, other = app_core._make_token("a"), app_core._make_token("v")
    app_core._remember_session(mine, "admin", "192.0.2.1")
    app_core._remember_session(other, "guest", "192.0.2.2")
    client.cookies.set(app_module._AUTH_COOKIE, mine)
    rows = client.get("/api/sessions").json()["sessions"]
    assert {r["user"]: r["current"] for r in rows} == {"admin": True, "guest": False}
    assert not any(other.split(".")[-1] in str(r) for r in rows)
    victim = next(r for r in rows if r["user"] == "guest")
    assert client.delete("/api/sessions/" + victim["id"]).json() == {"ok": True}
    assert app_core._token_role(other) is None and app_core._token_role(mine) == "a"
    assert [r["user"] for r in client.get("/api/sessions").json()["sessions"]] == ["admin"]


def test_new_address_and_a_series_of_failures_are_pushed(client, monkeypatch):
    said = []
    auth._failures.clear()
    monkeypatch.setattr(auth.alerts, "notify", lambda title, msg, group=None, **k: said.append(msg))
    auth._warn_new_address("192.0.2.1", "admin")
    assert not said                                    # the very first sign-in
    auth._audit("192.0.2.1", "login_ok", "admin")
    auth._warn_new_address("192.0.2.1", "admin")
    assert not said
    auth._warn_new_address("198.51.100.5", "admin")
    assert len(said) == 1 and "198.51.100.5" in said[0]
    for _ in range(auth.FAILED_SERIES):
        auth._login_failed("198.51.100.5", "login_fail", "root")
    assert len(said) == 2


def test_open_secret_files_are_found(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_text("x")
    key.chmod(0o644)
    monkeypatch.setattr(conf, "SSH_KEY", str(key))
    assert (str(key), "644") in app_module._open_secrets()
    key.chmod(0o600)
    assert str(key) not in [p for p, _ in app_module._open_secrets()]


def test_changes_are_audited(client):
    c = _as(client, "a")
    sid = c.post("/api/services", json={"type": "tcp", "host": "192.0.2.1", "port": 1, "name": "n"}).json()["id"]
    c.post(f"/api/services/{sid}/notify", json={"notify": False})
    c.delete(f"/api/services/{sid}")
    c.post("/api/virtual-switch", json={"id": "v1", "ports": 4})
    c.delete("/api/virtual-switch/v1")
    got = {r["action"] for r in c.get("/api/db/audit_log").json()["rows"]}
    assert {"service_add", "service_notify", "service_delete", "switch_save", "switch_delete"} <= got

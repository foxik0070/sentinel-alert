"""Findings of the independent audit of 2026.12.096."""
import asyncio
import datetime
import io
import json
import os
import ssl
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import honeypot_ipc
import honeypot_watch
import mikrotik
import routes.attacks
import routes.data
import service_checks
import siem_export
import threatintel


def test_one_ipv6_network_cannot_use_up_the_addresses_of_an_hour():
    limits = honeypot_ipc._Limits()
    got = sum(limits.admit(f"2001:db8:0:1::{i:x}") and not limits.no_block for i in range(1, 201))
    assert got == honeypot_ipc.MAX_PER_NETWORK              # the others are stored, not blocked
    assert limits.admit("2001:db8:0:1::1")                          # a known one goes on
    assert limits.admit("2001:db8:0:2::1") and limits.admit("192.0.2.1")


class _Answers(BaseHTTPRequestHandler):
    def do_GET(self):
        code = int(self.path.split("/")[1])
        self.send_response(code)
        if 300 <= code < 400:
            self.send_header("Location", "/200")
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def web():
    server = HTTPServer(("127.0.0.1", 0), _Answers)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.mark.parametrize("code", [200, 301, 401, 403, 503])
def test_an_expected_status_is_up(web, code):
    svc = {"id": "a", "target": f"{web}/{code}", "expected_status": code, "expected_text": "hello"}
    got = asyncio.run(service_checks._check_http(svc))
    assert got["up"] and got["status_code"] == code, got


def test_an_unexpected_status_stays_down(web):
    got = asyncio.run(service_checks._check_http({"id": "a", "target": f"{web}/401", "expected_status": 200}))
    assert got["up"] is False and got["status_code"] == 401


def test_the_certificate_is_read_without_verification(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(65537, 2048, default_backend())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "service.example.org")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3, hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("service.example.org")]), False)
            .sign(key, hashes.SHA256(), default_backend()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    server = HTTPServer(("127.0.0.1", 0), _Answers)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.handle_request, daemon=True).start()
    got = service_checks._check_ssl_sync("127.0.0.1", server.server_port, verify=False)
    server.server_close()
    assert got["valid"] and got["days_left"] == 3, got
    assert got["subject_cn"] == "service.example.org" and got["sans"] == ["service.example.org"]


def test_the_word_demo_hides_only_demo_addresses():
    import sqlite3
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE a (src_ip, payload)")
    conn.executemany("INSERT INTO a VALUES (?, ?)", [(honeypot_watch.DEMO_IPS[0], "demo"), ("203.0.113.6", "demo")])
    assert conn.execute("SELECT src_ip FROM a WHERE " + honeypot_watch.NOT_DEMO).fetchall() == [("203.0.113.6",)]


def test_a_database_backup_is_private(tmp_path, monkeypatch):
    import sqlite3
    db = tmp_path / "a.db"
    sqlite3.connect(db).execute("CREATE TABLE t (x)").connection.commit()
    monkeypatch.setattr(routes.data, "DB_PATH", str(db))
    monkeypatch.setattr(routes.data, "BACKUP_DIR", str(tmp_path / "backups"))
    old = os.umask(0o022)
    try:
        dest = routes.data._make_db_backup()
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "backups").st_mode) == 0o700


def test_a_negative_limit_is_not_no_limit():
    assert routes.attacks._bounded(-1) == 0 and routes.attacks._bounded(10 ** 9) == 50000


class _Page(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def test_a_maintenance_page_keeps_the_last_list_and_wide_networks_are_dropped(monkeypatch):
    monkeypatch.setattr(threatintel, "FEEDS", {"x": "http://192.0.2.1/x"})
    monkeypatch.setattr(threatintel, "_cache", {})
    monkeypatch.setattr(threatintel, "_ips", set())
    monkeypatch.setattr(threatintel, "_nets", [])
    monkeypatch.setattr(threatintel, "_meta", {"enabled": True})
    answer = [b"203.0.113.9\n0.0.0.0/0\n::/0\n198.51.100.0/24\n"]
    monkeypatch.setattr(threatintel.urllib.request, "urlopen", lambda *a, **k: _Page(answer[0]))
    threatintel._fetch()
    assert threatintel.is_known_bad("203.0.113.9") and threatintel.is_known_bad("198.51.100.7")
    assert not threatintel.is_known_bad("192.0.2.77")
    answer[0] = b"<html>maintenance</html>"
    threatintel._fetch()
    assert threatintel.is_known_bad("203.0.113.9")
    assert threatintel._meta["sources_detail"]["x"]["ok"] is False


def test_documents_refused_by_bulk_are_logged_and_429_sent_again(monkeypatch, capsys):
    answer = {"errors": True, "items": [{"index": {"status": 201}},
                                        {"index": {"status": 429, "error": {"reason": "busy"}}},
                                        {"index": {"status": 400, "error": {"reason": "mapping"}}}]}
    monkeypatch.setattr(siem_export.urllib.request, "urlopen", lambda *a, **k: _Page(json.dumps(answer).encode()))
    siem_export.configure("http://192.0.2.1:9200")
    try:
        assert siem_export._send_next([{"n": 1}, {"n": 2}, {"n": 3}]) == [{"n": 2}]
    finally:
        siem_export.configure("")
    assert "2 of 3 events refused" in capsys.readouterr().out


def test_commands_for_one_address_do_not_run_side_by_side(monkeypatch):
    running, most = [0], [0]
    wait = threading.Event()

    def run(cmd, **kw):
        running[0] += 1
        most[0] = max(most[0], running[0])
        wait.wait(0.2)
        running[0] -= 1
        return True, ""

    monkeypatch.setattr(mikrotik, "_run", run)
    monkeypatch.setattr(mikrotik.conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(mikrotik, "is_whitelisted", lambda ip: False)
    monkeypatch.setattr(mikrotik.blocks, "record", lambda *a, **k: None)
    monkeypatch.setattr(mikrotik, "_queue_discard", lambda *a: None)
    monkeypatch.setattr(mikrotik, "_refresh_soon", lambda: None)
    monkeypatch.setattr(mikrotik, "_note_block", lambda *a: None)
    threads = [threading.Thread(target=mikrotik.block_ip, args=("203.0.113.5", c, "1h")) for c in ("a", "short-a")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert most[0] == 1

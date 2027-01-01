"""A web page can get its visitor blocked for a short time only; the proxy monitor blocks an event once."""
import asyncio
import base64
import os
import re
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

import app_core
import feed
import honeypot
import ioc
import playbooks
import proxy_monitor
import runtime

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")
VISITOR = "8.8.4.4"
BROWSER = b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0\r\n"
GET = b"GET / HTTP/1.1\r\nHost: home.example.org:8080\r\n" + BROWSER + b"\r\n"

# what a page on another site can make a visitor's browser send to any port
FROM_A_PAGE = [
    ("http", GET),                                                              # <img src=http://address:8080/>
    ("redis", GET),                                                             # ... or any other port
    ("http", b"POST /login HTTP/1.1\r\nHost: x\r\n" + BROWSER + b"\r\nuser=a"),  # a form
    ("http", b"GET /recover HTTP/1.1\r\nHost: x\r\n" + BROWSER + b"\r\n"),
    ("http", b""),                                                              # <link rel=preconnect>
    ("http", b"GET /" + b"a" * 5000 + b" HTTP/1.1\r\n" + BROWSER + b"\r\n"),    # headers cut off by the capture limit
    ("http", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40),   # https://address:port
    ("http", b"\x00\x03\x00\x24\x21\x12\xa4\x42" + b"\x00" * 12),               # WebRTC TURN over TCP
    # a page whose own name was made to point here: any method, in some browsers its own User-Agent
    ("http", b"PUT /x HTTP/1.1\r\nHost: a.example.org:8080\r\n" + BROWSER + b"\r\n"),
    ("http", b"GET / HTTP/1.1\r\nHost: a.example.org:8080\r\nUser-Agent: x\r\nAccept-Language: en\r\n"
             b"Accept-Encoding: gzip, deflate\r\n\r\n"),
]
FROM_A_TOOL = [
    ("http", b"GET /.env HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8.5\r\n\r\n"),
    ("http", b"PUT / HTTP/1.1\r\nHost: 203.0.113.9:8080\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"),
    ("http", b"CONNECT /x HTTP/1.1\r\nHost: x\r\n" + BROWSER + b"\r\n"),       # a method no script may use
    ("redis", b"AUTH admin\r\n"),
    ("ssh", b"SSH-2.0-libssh_0.9\r\n"),
]


class _Writer:
    def get_extra_info(self, name):
        return (VISITOR, 1)

    def write(self, data):
        pass

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


def _blocked(monkeypatch, *sessions, auto=True, playbook=True, intel=True, geo=None, shared=None):
    """Sessions of one address through honeypot and broadcaster. Returns the blocks asked from the router."""
    blocked = []

    async def nothing(*a, **k):
        pass

    for name, value in (("MIKROTIK_AUTO_BLOCK", auto), ("MODE_TYPE", "home"), ("MIKROTIK_AUTO_BLOCK_THRESHOLD", 3),
                        ("MIKROTIK_ESCALATION", ""), ("THREATINTEL_AUTOBLOCK", intel),
                        ("MIKROTIK_SHORT_BLOCK_SECONDS", 3600)):
        monkeypatch.setattr(runtime.conf, name, value)
    monkeypatch.setattr(runtime.conf, "router_blocking", lambda: True)
    state = shared or (app_core._Recent(), {}, {})
    monkeypatch.setattr(runtime.mikrotik, "POOL", ThreadPoolExecutor(1))     # the order of the blocks is compared
    monkeypatch.setattr(runtime, "_auto_blocked", state[0])
    monkeypatch.setattr(runtime, "_auto_hits", state[1])
    monkeypatch.setattr(runtime, "_solid", state[2])
    monkeypatch.setattr(runtime, "_auto_block_ignored", lambda ip: False)
    monkeypatch.setattr(runtime, "_geo_reason", lambda ip: geo)
    monkeypatch.setattr(runtime, "_notify_block", nothing)
    monkeypatch.setattr(runtime, "_audit", lambda *a: None)
    monkeypatch.setattr(runtime.threatintel, "is_known_bad", lambda ip: True)    # the visitor is on a public list too
    monkeypatch.setattr(runtime.mikrotik, "block_ip",
                        lambda ip, comment, timeout: (blocked.append((comment, timeout)), (True, ""))[1])
    monkeypatch.setattr(runtime.alerts, "is_watched", lambda ip: False)
    monkeypatch.setattr(runtime.siem_export, "push", lambda ev: None)
    monkeypatch.setattr(playbooks, "load_rules",
                        lambda: [{"name": "r", "match": {}, "actions": ["block"]}] if playbook else [])
    monkeypatch.setitem(playbooks._cb, "block", runtime.playbook_block)
    monkeypatch.setattr(honeypot, "_persist", lambda event: None)
    monkeypatch.setattr(honeypot.geoip, "lookup", lambda ip: (50.0, 14.0, "XX", "isp"))
    monkeypatch.setattr(honeypot.bridge, "forward", nothing)

    async def run():
        queue = asyncio.Queue()
        monkeypatch.setattr(runtime, "_broadcast_queue", queue)
        monkeypatch.setattr(honeypot, "_broadcast_queue", queue)
        for protocol, request in sessions:
            reader = asyncio.StreamReader()
            reader.feed_data(request)
            reader.feed_eof()
            await honeypot._session(reader, _Writer(), protocol, 8080, b"", VISITOR)
        task = asyncio.ensure_future(runtime._broadcaster())
        await asyncio.sleep(0.3)
        task.cancel()

    asyncio.run(run())
    return blocked


SHORT_AUTO = ("short-sentinel-honeypot", "1h")
NORMAL_AUTO = ("sentinel-honeypot", "")
TOOL = ("redis", b"AUTH admin\r\n")


@pytest.mark.parametrize("session", FROM_A_PAGE, ids=["img", "other-port", "form", "maze", "preconnect", "long-url", "tls", "turn", "rebound-put", "rebound-ua"])
def test_what_a_web_page_can_send_blocks_only_for_a_short_time(monkeypatch, session):
    assert _blocked(monkeypatch, *[session] * 3, playbook=False, intel=False) == [SHORT_AUTO]


@pytest.mark.parametrize("session", FROM_A_TOOL, ids=["curl", "put", "connect", "redis", "ssh"])
def test_what_only_a_tool_can_send_blocks_as_long_as_before(monkeypatch, session):
    assert _blocked(monkeypatch, *[session] * 3, playbook=False, intel=False) == [NORMAL_AUTO]


def test_one_other_session_among_them_means_the_normal_block(monkeypatch):
    page = FROM_A_PAGE[0]
    assert _blocked(monkeypatch, page, TOOL, page, playbook=False, intel=False) == [NORMAL_AUTO]


def test_another_session_after_the_short_block_makes_it_normal(monkeypatch):
    page = FROM_A_PAGE[0]
    got = _blocked(monkeypatch, page, page, page, page, TOOL, TOOL, page, playbook=False, intel=False)
    assert got == [SHORT_AUTO, NORMAL_AUTO]


@pytest.mark.parametrize("path,short,normal", [
    ({"auto": False, "intel": False}, ("short-playbook:r", "1h"), ("playbook:r", "4w")),
    ({"playbook": False}, ("short-sentinel-threatintel", "1h"), ("sentinel-threatintel", "4w")),
    ({"playbook": False, "intel": False, "geo": "XX"}, SHORT_AUTO, NORMAL_AUTO),
], ids=["playbook", "threatintel", "geo"])
def test_every_automatic_path_follows_the_rule(monkeypatch, path, short, normal):
    page = FROM_A_PAGE[0]
    got = _blocked(monkeypatch, page, TOOL, **path)
    assert got[0] == short
    assert got[1:] == [normal]


def test_an_address_unblocked_by_hand_is_not_blocked_by_a_later_tool(monkeypatch):
    state = (app_core._Recent(), {}, {})
    page = FROM_A_PAGE[0]
    assert _blocked(monkeypatch, page, page, page, playbook=False, intel=False, shared=state) == [SHORT_AUTO]
    state[0].add(VISITOR, ttl=float("inf"))                             # what /api/mikrotik/unblock does
    assert _blocked(monkeypatch, TOOL, TOOL, TOOL, shared=state) == []


def test_addresses_with_browser_sessions_only_stay_out_of_the_exports():
    def rows(*payloads):
        return [{"ts": "2026-12-20T10:00:0%d" % i, "src_ip": VISITOR, "dst_port": 8080, "protocol": "http",
                 "country": "XX", "isp": "i", "payload": p} for i, p in enumerate(payloads)]
    public, ignored = (lambda ip: True), (lambda ip: False)
    page = "[browser-like | ua=Mozilla/5.0] GET /"
    assert ioc.build(rows(*[page] * 5), public, ignored)["ips"] == []
    assert feed.build(rows(*[page] * 5), public, ignored) == []
    mixed = rows(page, page, "[login=admin] x")
    assert ioc.build(mixed, public, ignored)["ips"][0]["hits"] == 3
    assert feed.build(mixed, public, ignored)[0]["hits"] == 3


def _attack(ts="2026-12-26T10:00:00"):
    return {"ts": ts, "src_ip": VISITOR, "dst_port": 1, "protocol": "https", "domain": "-"}


def test_an_event_recorded_before_a_restart_is_not_sent_again(tmp_path, monkeypatch):
    db = str(tmp_path / "a.db")
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY, ts, src_ip, dst_port, protocol, payload, "
                  "country, lat, lon, isp)")
    monkeypatch.setattr(proxy_monitor, "_boot_id", None)
    assert proxy_monitor.record_attack(db, _attack()) is True
    assert proxy_monitor.record_attack(db, _attack()) is True        # the same second again, same run
    monkeypatch.setattr(proxy_monitor, "_boot_id", None)             # restart
    assert proxy_monitor.record_attack(db, _attack()) is False
    assert proxy_monitor.record_attack(db, _attack("2026-12-26T10:00:05")) is True
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT COUNT(*) FROM attacks").fetchone()[0] == 2


def test_the_memory_of_seen_lines_drops_the_oldest_only(monkeypatch):
    seen = []
    monkeypatch.setattr(proxy_monitor, "_SEEN_MAX", 3)
    monkeypatch.setattr(proxy_monitor, "_seen", {})
    monkeypatch.setattr(proxy_monitor, "_on_attack", seen.append)
    monkeypatch.setattr(proxy_monitor.geoip, "lookup", lambda ip: (50.0, 14.0, "XX", "isp"))
    lines = ['8.8.4.4 [02/Dec/2026:10:00:0%d +0100] "-" -> 127.0.0.1:1 0/0 0.1s' % i for i in range(4)]
    proxy_monitor._process_lines(lines)
    proxy_monitor._process_lines(lines[1:])
    assert len(seen) == 4


def test_every_configured_log_is_read(tmp_path, monkeypatch):
    for name, count in (("public", 5), ("internal", 300)):
        (tmp_path / name).write_text("".join("%s %d\n" % (name, i) for i in range(count)))
    real = subprocess.run
    monkeypatch.setattr(proxy_monitor, "_server", "proxy.example.org")
    monkeypatch.setattr(proxy_monitor.sshopts, "control_opts", lambda: [])
    monkeypatch.setattr(proxy_monitor.subprocess, "run", lambda cmd, **kw: real(["sh", "-c", cmd[-1]], **kw))
    files = [str(tmp_path / "public"), str(tmp_path / "missing"), str(tmp_path / "internal")]
    monkeypatch.setattr(proxy_monitor, "_log_files", files)
    lines = proxy_monitor._fetch_lines(200)                          # a missing file is not a lost connection
    assert "public 0" in lines and "internal 299" in lines and len(lines) == 205


def test_the_proxy_debug_output_is_for_an_admin(monkeypatch):
    import routes.sniproxy as route
    monkeypatch.setattr(route, "_is_authed", lambda request, allow_token=True, require_admin=False: not require_admin)
    monkeypatch.setattr(proxy_monitor, "_fetch_lines", lambda n: pytest.fail("ran ssh for a viewer"))
    assert route.sniproxy_debug(None).status_code == 401


def test_the_service_worker_precaches_only_files_that_exist():
    text = open(os.path.join(STATIC, "sw.js"), encoding="utf-8").read()
    shell = re.search(r"const SHELL = \[(.*?)\];", text, re.S).group(1)
    missing = [p for p in re.findall(r"'/static/([^']+)'", shell) if not os.path.isfile(os.path.join(STATIC, p))]
    assert missing == []


@pytest.mark.parametrize("ip", ["2a00:1450::1%<button data-click=x>", "2a00:1450::1%eth0"])
def test_an_address_with_a_zone_is_not_public(ip):
    assert app_core._is_public_ip(ip) is False


def test_the_address_menu_escapes_the_address():
    text = open(os.path.join(STATIC, "js", "11-ux.js"), encoding="utf-8").read()
    assert 'class="ctx-head">${_escHtml(ip)}' in text

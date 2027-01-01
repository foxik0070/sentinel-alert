"""The web maze (webmaze.py): the pages, the limits, what is reported and how blocking treats a source inside."""
import asyncio
import json
import re
import sqlite3

import pytest

import conf
import honeypot
import honeypot_ipc
import runtime
import webmaze

A, B = "45.33.0.9", "45.33.0.10"


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    webmaze.configure("k" * 64)
    webmaze._sessions.clear()
    runtime._maze_since.clear()
    monkeypatch.setattr(honeypot, "_maze_lock", None)


def get(path, ip=A, token="", now=None, headers="", method="GET", browser=False):
    auth = "Authorization: Bearer %s\r\n" % token if token else ""
    return webmaze.respond(ip, ("%s %s HTTP/1.1\r\n%s%s\r\n" % (method, path, auth, headers)).encode(), browser, "", now)


def split(answer):
    head, _, body = answer[0].partition(b"\r\n\r\n")
    return head.decode(), body.decode()


def links(body):
    paths = re.findall(r"(/(?:api/v1/records|git|ci/job|storage|vault/v1/secret|mail|people|staff)/[0-9a-f]+-[0-9a-f]{16})", body)
    return list(dict.fromkeys(paths))


def guest(ip=A, now=None):
    data = json.loads(split(get("/api/v1/guest", ip, now=now))[1])
    return data["access_token"], data["start"]


def test_every_leak_works_and_leads_to_another_kind_without_end():
    token, path = guest(now=0.0)
    seen = []
    for step in range(60):
        head, body = split(get(path, token=token, now=step * 2.0))
        assert head.startswith("HTTP/1.1 200"), (path, head)
        assert token in body                                        # the leak is the credential for the next page
        kind = webmaze._parse(path)[0]
        seen.append(kind)
        nxt = links(body)
        assert len(nxt) == 2 and kind not in {webmaze._parse(p)[0] for p in nxt}
        assert len(body) <= webmaze.MAX_BODY
        path = nxt[0]
    assert set(seen) == set(webmaze.KINDS) and webmaze._sessions[A].depth == 60


def test_pages_are_computed_and_carry_nothing_dangerous():
    token, path = guest()
    first = get(path, token=token)[0]
    webmaze._sessions.clear()
    assert get(path, token=token)[0] == first
    bodies = [split(get(p, token=token))[1] for p in ["/", "/robots.txt", "/api", "/staff", "/api/v1/guest"] + ["/" + k for k in webmaze.KINDS
                                                                                                               if k != "api"]]
    bodies.append(split(get(path, token=token))[1])
    for body in bodies:
        assert not re.search(r"https?://|(?<![0-9.])(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+|<script|<form|<img", body)
    out = split(get("/api/v1/guest?next=https://example.org/x<b>", token=token, headers="Host: evil.example.org\r\n"))
    assert "example.org" not in out[0] + out[1] and "<b>" not in out[1] and "Location" not in out[0]


def test_other_addresses_of_the_honeypot_are_not_touched():
    for path in ("/admin", "/.git/config", "/recover", "/git/config", "/api/v2", "//", "/storage/x"):
        assert get(path) is None, path
    assert webmaze.respond(A, b"SSH-2.0-x\r\n", False, "") is None and webmaze.respond(A, b"", False, "") is None


def test_a_token_is_wanted_and_a_made_up_page_is_not_served():
    token, path = guest()
    assert split(get(path))[0].startswith("HTTP/1.1 401") and split(get("/vault"))[0].startswith("HTTP/1.1 401")
    assert split(get(path, token="qv_" + "0" * 24))[0].startswith("HTTP/1.1 401")
    forged = path[:-1] + ("0" if path[-1] != "0" else "1")
    assert split(get(forged, token=token))[0].startswith("HTTP/1.1 404") and webmaze._sessions[A].depth == 0
    assert split(get(path, method="HEAD", token=token))[1] == ""
    for request in (get(path + "?token=" + token), get(path, headers="X-Vault-Token: %s\r\n" % token)):
        assert split(request)[0].startswith("HTTP/1.1 200")
    import base64
    basic = base64.b64encode(("x:" + token).encode()).decode()
    assert split(get(path, headers="Authorization: Basic %s\r\n" % basic))[0].startswith("HTTP/1.1 200")


def test_a_token_used_from_another_address_links_the_two():
    token, path = guest(A)
    reports = get(path, ip=B, token=token)[1]
    assert reports[-1]["ip"] == B and reports[-1]["linked"] == [A]
    body = split(get(path, ip=B, token=token))[1]
    assert token not in body and webmaze.token_for(B) in body and A not in body
    assert webmaze.token_owner(webmaze.token_for("2001:db8::7").encode()) == "2001:db8::7"


def test_rate_limit_memory_and_expiry(monkeypatch):
    for i in range(webmaze.RATE_PER_MIN):
        assert split(get("/", now=100.0))[0].startswith("HTTP/1.1 200")
    assert split(get("/", now=100.0))[0].startswith("HTTP/1.1 429")
    assert split(get("/", now=161.0))[0].startswith("HTTP/1.1 200")
    monkeypatch.setattr(webmaze, "MAX_SESSIONS", 5)
    for i in range(20):
        get("/", ip="45.33.1.%d" % i, now=200.0)
    assert len(webmaze._sessions) == 5
    webmaze.flush(200.0 + webmaze.SESSION_TTL + 1)
    assert not webmaze._sessions


def test_first_requests_are_reported_at_once_later_ones_in_a_summary():
    at_once = [len(get("/", now=float(i))[1]) for i in range(40)]
    assert at_once == [1] * webmaze.EARLY + [0] * (40 - webmaze.EARLY)
    assert webmaze.flush(20.0) == []
    [report] = webmaze.flush(100.0)
    assert report["requests"] == 40 and webmaze.flush(200.0) == []


class Peer:
    def __init__(self, request, ip=A):
        self.chunks, self.out, self.ip = [request], b"", ip

    async def read(self, n):
        return self.chunks.pop(0) if self.chunks else b""

    def write(self, data):
        self.out += data

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass

    def get_extra_info(self, name):
        return (self.ip, 40000)


def visit(request, ip=A):
    peer = Peer(request, ip)
    asyncio.run(honeypot._handle(peer, peer, "http", 8080, honeypot.HTTP_RESPONSE))
    return peer.out


ROOT = b"GET / HTTP/1.1\r\nUser-Agent: curl/8\r\n\r\n"


def test_a_request_sent_in_parts_is_judged_whole(monkeypatch):
    sent = []
    monkeypatch.setattr(honeypot, "_forward", sent.append)
    monkeypatch.setattr(conf, "HONEYPOT_WEB_MAZE", True)
    peer = Peer(b"G")
    peer.chunks += [b"ET / HTTP/1.1\r\nUser-Agent: ", b"curl/8\r\n", b"\r\n"]
    asyncio.run(honeypot._handle(peer, peer, "http", 8080, honeypot.HTTP_RESPONSE))
    assert b"200 OK" in peer.out and sent[-1]["kind"] == "webmaze" and not peer.chunks


def test_the_first_read_waits_for_the_announced_body_only():
    head = b"POST /x HTTP/1.1\r\nContent-Length: 9\r\n\r\n"
    peer = Peer(head)
    peer.chunks += [b"user", b"=root", b"never read"]
    assert asyncio.run(honeypot._read_first(peer)) == head + b"user=root" and peer.chunks == [b"never read"]
    hello = Peer(b"\x16\x03\x01")
    hello.chunks.append(b"more")
    assert asyncio.run(honeypot._read_first(hello)) == b"\x16\x03\x01" and hello.chunks == [b"more"]


def test_off_by_default_and_the_honeypot_is_as_before(monkeypatch):
    sent = []
    monkeypatch.setattr(honeypot, "_forward", sent.append)
    assert conf.HONEYPOT_WEB_MAZE is False and conf.HONEYPOT_WEB_MAZE_HOLD == 0
    assert visit(ROOT) == honeypot.HTTP_RESPONSE and [m["kind"] for m in sent] == ["attack"]
    monkeypatch.setattr(conf, "HONEYPOT_WEB_MAZE", True)
    assert b"200 OK" in visit(ROOT) and sent[-1]["kind"] == "webmaze" and sent[-1]["src_ip"] == A
    assert visit(b"GET /admin HTTP/1.1\r\n\r\n") == honeypot.HTTP_RESPONSE and sent[-1]["kind"] == "attack"
    assert visit(ROOT, "192.168.1.5") == b""                       # private addresses: closed without an answer, as before


@pytest.fixture
def store(tmp_path, monkeypatch):
    import db_init
    path = str(tmp_path / "alerts.db")
    monkeypatch.setattr(db_init, "DB_PATH", path, raising=False)
    monkeypatch.setattr(honeypot, "DB_PATH", path)
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE attacks (id INTEGER PRIMARY KEY, ts TEXT, src_ip TEXT, dst_port INTEGER, protocol TEXT, "
                       "payload TEXT, country TEXT, lat REAL, lon REAL, isp TEXT);"
                       "CREATE TABLE webmaze (ip TEXT PRIMARY KEY, ts TEXT, first TEXT, depth INTEGER, requests INTEGER, "
                       "counter INTEGER, services TEXT, linked TEXT, attack_id INTEGER);"
                       "CREATE TABLE held_blocks (ip TEXT, comment TEXT, timeout TEXT, due REAL, PRIMARY KEY (ip, comment));")
    conn.close()

    async def quiet(event):
        return True

    monkeypatch.setattr(honeypot.bridge, "forward", quiet)
    monkeypatch.setattr(conf, "HONEYPOT_WEB_MAZE", True)

    def rows(sql):
        conn = sqlite3.connect(path)
        try:
            return conn.execute(sql).fetchall()
        finally:
            conn.close()
    return rows


def test_the_web_service_keeps_one_summary_per_source(store, monkeypatch):
    queue = asyncio.Queue()
    monkeypatch.setattr(honeypot, "_broadcast_queue", queue)

    def message(**kw):
        return json.dumps({"kind": "webmaze", "src_ip": A, "depth": 0, "requests": 1, "services": ["site"], "linked": [],
                           "line": "GET / HTTP/1.1", "creds": "ua=curl/8", "browser": False, **kw}).encode()

    async def run():
        limits = honeypot_ipc._Limits()
        for kw in ({}, {"depth": 3, "requests": 7, "services": ["site", "git"]}, {"depth": 1, "requests": 2, "linked": [B]}):
            assert await honeypot_ipc.handle_message(message(**kw), limits)
        for bad in ({"depth": -1}, {"requests": "9"}, {"linked": ["x"]}, {"services": None}):
            assert not await honeypot_ipc.handle_message(message(**bad), limits)
        return [queue.get_nowait() for _ in range(queue.qsize())]

    events = asyncio.run(run())
    [(payload,)] = store("SELECT payload FROM attacks")
    assert payload == "[ua=curl/8 | web_maze=depth 3, 9 requests, site git, linked %s] GET / HTTP/1.1" % B
    assert store("SELECT depth, requests, services, linked FROM webmaze") == [(3, 9, "site git", B)]
    assert [e["hits"] for e in events if e["type"] == "maze_hit"] == [6, 2]
    assert sum(e["type"] == "attack" for e in events) == 1 and any("web maze" in e.get("msg", "") for e in events)


class Blocking:
    def __init__(self, monkeypatch, hold):
        self.blocked, self.slept = [], []
        for name, value in (("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home"), ("MIKROTIK_AUTO_BLOCK_THRESHOLD", 3),
                            ("HONEYPOT_WEB_MAZE_HOLD", hold), ("MIKROTIK_ESCALATION", ""), ("THREATINTEL_AUTOBLOCK", False),
                            ("MIKROTIK_HOST", "192.0.2.1"), ("MIKROTIK_PUSH", True)):
            monkeypatch.setattr(conf, name, value)
        import app_core
        runtime._auto_hits.clear()
        monkeypatch.setattr(runtime, "_auto_blocked", app_core._Recent())
        monkeypatch.setattr(runtime, "_auto_block_ignored", lambda ip: False)
        monkeypatch.setattr(runtime, "_geo_reason", lambda ip: None)
        monkeypatch.setattr(runtime.mikrotik, "block_ip", lambda ip, *a: (self.blocked.append(ip) or True, ""))
        monkeypatch.setattr(runtime.playbooks, "evaluate", lambda ev: None)

        async def quiet(*a):
            pass

        monkeypatch.setattr(runtime, "_notify_block", quiet)
        monkeypatch.setattr(runtime, "_audit", lambda *a: None)
        real = asyncio.sleep

        async def sleep(seconds):
            if seconds > 1:
                self.slept.append(seconds)
                return await real(0.2)
            await real(seconds)

        monkeypatch.setattr(runtime.asyncio, "sleep", sleep)
        self.real = real

    def feed(self, monkeypatch, *events):
        async def run():
            queue = asyncio.Queue()
            monkeypatch.setattr(runtime, "_broadcast_queue", queue)
            for e in events:
                queue.put_nowait({"source": "honeypot", "src_ip": "8.8.4.4", "web_maze": True, **e})
            task = asyncio.create_task(runtime._broadcast_events())
            await self.real(0.1)
            early = list(self.blocked)
            await self.real(0.3)
            task.cancel()
            return early

        return asyncio.run(run())


@pytest.mark.parametrize("hold", [0, 30])
def test_blocking_of_a_source_in_the_maze(monkeypatch, hold):
    b = Blocking(monkeypatch, hold)
    early = b.feed(monkeypatch, {"type": "attack"}, {"type": "maze_hit", "hits": 1})
    assert early == [] and b.blocked == []                          # two requests: under the threshold, as ever
    early = b.feed(monkeypatch, {"type": "maze_hit", "hits": 50})
    assert b.blocked == ["8.8.4.4"]
    if hold:
        assert early == [] and 1700 < b.slept[0] <= 1800            # sent only when the time is up
    else:
        assert early == ["8.8.4.4"] and not b.slept


def test_a_waiting_block_survives_a_restart(store, monkeypatch):
    import app_core
    import runtime
    monkeypatch.setattr(app_core, "DB_PATH", honeypot.DB_PATH)
    for name, value in (("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home")):
        monkeypatch.setattr(runtime.conf, name, value)
    monkeypatch.setattr(runtime.conf, "router_blocking", lambda: True)
    monkeypatch.setattr(runtime, "_auto_block_ignored", lambda ip: False)
    blocked, waits = [], []
    monkeypatch.setattr(runtime.mikrotik, "block_ip", lambda *a: (blocked.append(a), (False, ""))[1])
    monkeypatch.setattr(runtime.mikrotik, "is_pending", lambda ip: True)

    async def first_run():
        async def never():
            pass
        runtime._later(never(), 3600, ("203.0.113.9", "sentinel-honeypot", ""))
        for task in list(runtime._held):
            task.cancel()                       # the service stops
        await asyncio.sleep(0)

    asyncio.run(first_run())
    assert len(store("SELECT * FROM held_blocks")) == 1
    real = asyncio.sleep

    async def no_wait(seconds):
        waits.append(seconds)
        await real(0)

    async def second_run():
        monkeypatch.setattr(runtime.asyncio, "sleep", no_wait)
        runtime._restore_held()
        await asyncio.gather(*runtime._held)

    asyncio.run(second_run())
    assert blocked == [("203.0.113.9", "sentinel-honeypot", "")] and 3500 < waits[0] <= 3600
    assert store("SELECT * FROM held_blocks") == []

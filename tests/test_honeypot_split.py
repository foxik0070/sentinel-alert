"""The honeypot as its own service: what it sends and what the web service accepts from it."""
import asyncio
import configparser
import json
import sqlite3

import conf
import db_init
import decoy
import honeypot
import honeypot_conf
import honeypot_ipc
import honeypot_service

import pytest


@pytest.fixture
def published(monkeypatch):
    seen = []

    async def publish(ts, protocol, port, src_ip, text, creds, ja3=""):
        seen.append(dict(ts=ts, protocol=protocol, port=port, src_ip=src_ip, payload=text, creds=creds, ja3=ja3))

    monkeypatch.setattr(honeypot, "_publish", publish)
    monkeypatch.setattr(conf, "HONEYPOT_EXTRA", ["ftp"])
    monkeypatch.setattr(conf, "HONEYPOT_SSH_PORT", 2222)
    return seen


def _msg(**kw):
    base = {"kind": "attack", "protocol": "ssh", "src_ip": "8.8.8.8", "payload": "x", "creds": "login=a:b"}
    return json.dumps({**base, **kw}).encode()


def _handle(line, limits=None):
    return asyncio.run(honeypot_ipc.handle_message(line, limits or honeypot_ipc._Limits()))


def test_a_good_event(published):
    assert _handle(_msg(dst_port=1, country="XX", ja3="nonsense"))
    assert published[0]["port"] == 2222 and published[0]["ja3"] == ""      # the port is never taken from the message
    assert published[0]["creds"] == "login=a:b"


@pytest.mark.parametrize("line", [
    b"", b"nonsense", b"[]", b"null", b'"x"', b"[" * 20000,
    _msg(kind="block"), _msg(protocol="smb"), _msg(protocol=["ssh"]), _msg(protocol="webhook"),
    _msg(src_ip="192.168.1.1"), _msg(src_ip="127.0.0.1"), _msg(src_ip="::1"), _msg(src_ip="224.0.0.1"),
    _msg(src_ip="0.0.0.0"), _msg(src_ip="8.8.8.8; reboot"), _msg(src_ip="fe80::1%eth0"), _msg(src_ip=134744072),
    _msg(src_ip="::ffff:192.168.1.1"),
])
def test_refused(published, line):
    assert not _handle(line)
    assert not published


def test_sizes_and_times(published):
    assert _handle(_msg(payload="a" * 60000, creds=5, ts="1999-01-01T00:00:00"))
    assert len(published[0]["payload"]) == honeypot.MAX_SESSION and published[0]["creds"] == ""
    assert not published[0]["ts"].startswith("1999")


def test_rate_limits(published, monkeypatch):
    monkeypatch.setattr(honeypot_ipc, "MAX_ADDRESSES_PER_HOUR", 2)
    monkeypatch.setattr(honeypot_ipc, "MAX_EVENTS_PER_MIN", 4)
    limits = honeypot_ipc._Limits()
    got = [_handle(_msg(src_ip=ip), limits) for ip in ("8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.1", "8.8.8.2", "8.8.8.1")]
    assert got == [True, True, False, True, True, False]


def test_decoy_token_is_checked_by_the_web_service(published, monkeypatch):
    calls = []
    monkeypatch.setattr(decoy, "token_used", lambda h, ip: calls.append(("token", h, ip)))
    monkeypatch.setattr(decoy, "played", lambda ip: calls.append(("played", ip)))
    monkeypatch.setattr(decoy, "host_of", lambda t: "web1" if t == "good" else "")
    assert _handle(_msg(kind="maze", src_ip="192.168.1.7", token="good"))
    assert _handle(_msg(kind="maze", src_ip="192.168.1.7", token="bad"))
    assert _handle(_msg(kind="maze", token=None))
    assert calls == [("token", "web1", "192.168.1.7"), ("played", "8.8.8.8")]


def test_honeypot_side_sends_instead_of_storing(monkeypatch):
    sent = []
    monkeypatch.setattr(honeypot, "_forward", sent.append)
    monkeypatch.setattr(honeypot, "_persist", lambda e: pytest.fail("the honeypot must not touch the database"))
    monkeypatch.setattr(decoy, "host_of", lambda t: pytest.fail("the token is checked by the web service"))
    asyncio.run(honeypot._record("ssh", 2222, "8.8.8.8", "p", "login=a:b"))

    class W:
        def write(self, b): pass
        async def drain(self): pass
        def close(self): pass
        async def wait_closed(self): pass

    asyncio.run(honeypot._recover(W(), "8.8.8.8", b"GET /recover?token=rk_x HTTP/1.1\r\n\r\n"))
    assert [m["kind"] for m in sent] == ["attack", "maze", "attack"]
    assert sent[1]["token"] == "rk_x"


def test_over_the_socket_into_the_database(monkeypatch, tmp_path):
    """Sender -> socket -> web service -> attacks table, with events sent while the web service was away."""
    monkeypatch.setattr(db_init, "DB_PATH", str(tmp_path / "a.db"), raising=False)
    monkeypatch.setattr(honeypot, "DB_PATH", str(tmp_path / "a.db"))
    db_init.init()
    forwarded = []

    async def forward(ev):
        forwarded.append(ev)

    monkeypatch.setattr(honeypot.bridge, "forward", forward)
    path = str(tmp_path / "s")

    async def run():
        sender = honeypot_service.Sender(path)
        sender.put(json.loads(_msg(payload="before")))
        task = asyncio.create_task(sender.run())
        await asyncio.sleep(0.2)                            # nobody listens yet
        queue = asyncio.Queue()
        server = await honeypot_ipc.serve(queue, path)
        sender.put(json.loads(_msg(payload="after")))
        for _ in range(100):
            if queue.qsize() >= 4:
                break
            await asyncio.sleep(0.05)
        task.cancel()
        server.close()
        return queue.qsize()

    assert asyncio.run(run()) == 4                          # attack + log line, twice
    rows = sqlite3.connect(tmp_path / "a.db").execute("SELECT payload, dst_port FROM attacks ORDER BY id").fetchall()
    assert rows == [("[login=a:b] before", 2222), ("[login=a:b] after", 2222)]
    assert len(forwarded) == 2


def test_the_honeypot_gets_no_secrets(tmp_path):
    src = tmp_path / "full.conf"
    src.write_text("[auth]\npassword = hunter2\n[mikrotik]\nservice_token = t\n[honeypot]\nssh_port = 2200\n"
                   "notice = 100% monitored\ndecoy_secret = s3cret\nsocket = /x\nextra_services = ftp,minecraft\n")
    out = tmp_path / "hp.conf"
    honeypot_conf.main(str(src), str(out))
    c = configparser.ConfigParser(interpolation=None)
    c.read(out)
    assert c.sections() == ["honeypot"]
    assert dict(c["honeypot"]) == {"ssh_port": "2200", "notice": "100% monitored", "extra_services": "ftp,minecraft"}
    honeypot_conf.main(str(tmp_path / "missing"), str(out))
    assert "hunter2" not in out.read_text() and "ssh_port" not in out.read_text()


def test_every_honeypot_option_is_passed_on_or_withheld_on_purpose():
    import pathlib
    import re
    used = set(re.findall(r'_s\("honeypot", "(\w+)"|_i\("honeypot", "(\w+)"', pathlib.Path(conf.__file__).read_text()))
    keys = {a or b for a, b in used}
    assert keys - set(honeypot_conf.KEEP) == {"socket", "decoy_secret", "decoy_accept_unsigned"}

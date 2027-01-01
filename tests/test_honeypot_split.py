"""The honeypot as its own service: what it sends and what the web service accepts from it."""
import asyncio
import configparser
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time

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

    async def publish(ts, protocol, port, src_ip, text, creds, ja3="", extra=None):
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
    assert got == [True, True, True, True, True, False]      # the third address is over the hour: stored, not blocked


def test_one_address_does_not_use_up_the_limit_of_the_others(published, capsys):
    limits = honeypot_ipc._Limits()
    got = [_handle(_msg(src_ip="8.8.8.1"), limits) for _ in range(1500)]
    assert got.count(True) == honeypot_ipc.MAX_PER_ADDRESS and got[:3] == [True] * 3
    assert _handle(_msg(src_ip="8.8.8.2"), limits)
    for i in range(12):                                     # many of them use up the common limit
        for _ in range(honeypot_ipc.MAX_PER_ADDRESS):
            _handle(_msg(src_ip=f"8.8.7.{i}"), limits)
    assert limits.count >= honeypot_ipc.MAX_EVENTS_PER_MIN
    assert [_handle(_msg(src_ip="8.8.8.3"), limits) for _ in range(3)] == [True, True, False]
    limits.minute -= 61
    assert _handle(_msg(src_ip="8.8.8.1"), limits)
    said = capsys.readouterr().out
    assert "8.8.8.1 1380" in said and "over the limit were not stored" in said and not limits.dropped


def test_the_common_limit_and_the_memory_stay_bounded(published):
    limits = honeypot_ipc._Limits()
    for i in range(honeypot_ipc.MAX_ADDRESSES_PER_HOUR + 700):
        for _ in range(3):
            limits.admit(f"45.{i >> 8}.{i & 255}.1")
    assert limits.count <= 2 * honeypot_ipc.MAX_EVENTS_PER_MIN
    assert len(limits.stored) <= honeypot_ipc.MAX_ADDRESSES_PER_HOUR and len(limits.dropped) <= honeypot_ipc.MAX_ADDRESSES_PER_HOUR + 1


def test_one_address_does_not_push_the_others_out_of_the_buffer():
    async def run():
        sender = honeypot_service.Sender("/nonexistent")
        sender.put({"src_ip": "192.0.2.1"})
        for _ in range(3000):
            sender.put({"src_ip": "192.0.2.2"})
        assert len(sender.waiting) == 1 + honeypot_service.BUFFER_PER_ADDRESS and sender.lost == 3000 - honeypot_service.BUFFER_PER_ADDRESS
        for i in range(3000):
            sender.put({"src_ip": f"192.0.{i >> 8}.{i & 255}"})
        assert len(sender.waiting) == honeypot_service.BUFFER == sum(sender.of_address.values())
        assert len(sender.of_address) <= honeypot_service.BUFFER
    asyncio.run(run())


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


@pytest.mark.parametrize("web_service", [True, False])
def test_a_stop_delivers_what_is_waiting(web_service, tmp_path, capsys):
    path, got = str(tmp_path / "s"), []

    async def run():
        async def client(reader, writer):
            await asyncio.sleep(0.3)                        # slower than the sender: the last lines wait in its transport
            while line := await reader.readline():
                got.append(json.loads(line)["n"])
            writer.close()

        server = await asyncio.start_unix_server(client, path) if web_service else None
        sender = honeypot_service.Sender(path)
        for n in range(500):
            sender.put({"n": n, "payload": "x" * 1000})
        task = asyncio.create_task(sender.run())
        await sender.finish(limit=3 if web_service else 0.2)
        task.cancel()
        await asyncio.sleep(0.5)
        if server:
            server.close()

    asyncio.run(run())
    assert got == (list(range(500)) if web_service else [])
    assert ("at least 500 event(s) not delivered" in capsys.readouterr().out) != web_service


def test_sigterm_ends_the_service_cleanly(tmp_path):
    """The whole process: SIGTERM while an event waits for a web service that is just starting."""
    conf_file = tmp_path / "hp.conf"
    conf_file.write_text("[honeypot]\nhost = 127.0.0.1\nssh_port = 52922\nhttp_port = 52980\n")
    root = os.path.dirname(os.path.abspath(honeypot_service.__file__))
    env = {**os.environ, "SENTINEL_CONF": str(conf_file), "SENTINEL_PATHS_DATA_DIR": str(tmp_path),
           "SENTINEL_HONEYPOT_SOCKET": str(tmp_path / "s"), "PYTHONUNBUFFERED": "1"}
    code = "import asyncio, honeypot, honeypot_service as s\n" \
           "start = s.honeypot_ipc.start_listeners\n" \
           "async def started(q):\n    r = await start(q)\n    honeypot._forward({'kind': 'test'})\n    return r\n" \
           "s.honeypot_ipc.start_listeners = started\nasyncio.run(s.main())\n"
    proc = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=root, env=env, stdout=subprocess.PIPE, text=True)
    try:
        for line in proc.stdout:
            if "listening" in line:
                break
        time.sleep(0.5)
        with socket.socket(socket.AF_UNIX) as web:
            proc.send_signal(signal.SIGTERM)
            time.sleep(0.3)
            web.bind(str(tmp_path / "s"))
            web.listen()
            web.settimeout(5)
            conn, _ = web.accept()
            with conn, conn.makefile() as f:
                assert json.loads(f.readline()) == {"kind": "test"}
        assert proc.wait(10) == 0
    finally:
        proc.kill()
        proc.stdout.close()


def test_a_stop_during_the_preparation_is_not_a_failure():
    root = os.path.dirname(os.path.abspath(honeypot_service.__file__))
    with open(os.path.join(root, "service", "sentinel-alert-honeypot.service")) as f:
        assert "\nSuccessExitStatus=SIGTERM\n" in f.read()

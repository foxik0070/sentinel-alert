"""Alert reports by itself that the honeypot cannot deliver events or has gone unusually silent."""
import asyncio
import json
import os
import socket
import sqlite3
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

import alerts
import db_init
import honeypot_ipc
import honeypot_service
import honeypot_watch
import texts

NOW = datetime(2026, 6, 20, 12, 0, 0)
LISTENING = honeypot_ipc.listening


@pytest.fixture
def env(monkeypatch, tmp_path):
    db = str(tmp_path / "a.db")
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setattr(honeypot_watch, "DB_PATH", db)
    monkeypatch.setattr(honeypot_watch, "STATE_PATH", str(tmp_path / "watch.json"))
    monkeypatch.setattr(honeypot_watch, "STATUS_PATH", str(tmp_path / "delivery.json"))
    monkeypatch.setattr(honeypot_watch.conf, "HONEYPOT_SOCKET", "split")
    monkeypatch.setattr(honeypot_ipc, "listening", lambda path: True)
    sent = []
    monkeypatch.setattr(alerts, "notify", lambda title, msg, **k: sent.append(title))
    return db, sent


def _fill(db, every, days=10, last=NOW, protocol="ssh", payload=""):
    ts, rows = last - timedelta(days=days), []
    while ts <= last:
        rows.append((ts.isoformat(), honeypot_watch.DEMO_IPS[0] if payload == "demo" else "8.8.8.8", 2222, protocol, payload))
        ts += every
    c = sqlite3.connect(db)
    c.executemany("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload) VALUES (?,?,?,?,?)", rows)
    c.commit()
    c.close()


def _tick(now, queue=None):
    asyncio.run(honeypot_watch.tick(queue, now=now))


def test_silence_is_reported_once_and_recovery_after_a_new_event(env):
    db, sent = env
    _fill(db, timedelta(minutes=5))
    _tick(NOW + timedelta(minutes=90))
    assert not sent and honeypot_watch.finding() is None
    _tick(NOW + timedelta(hours=2, minutes=1))
    _tick(NOW + timedelta(hours=3))
    assert len(sent) == 1
    assert honeypot_watch.finding()["status"] == "active"
    _fill(db, timedelta(days=1), days=0, last=NOW + timedelta(hours=4))
    _tick(NOW + timedelta(hours=4, minutes=1))
    assert len(sent) == 2 and honeypot_watch.finding()["status"] == "ok"
    assert honeypot_watch.finding()["message"] == texts.t("hp_silence_ok_body")


def test_the_alarm_stays_however_long_the_silence_is(env):
    db, sent = env
    _fill(db, timedelta(minutes=5))
    _tick(NOW + timedelta(hours=3))
    _tick(NOW + timedelta(days=30))
    assert len(sent) == 1 and honeypot_watch.finding()["status"] == "active"


@pytest.mark.parametrize("kw", [
    dict(every=timedelta(hours=3)),                     # quiet instance: a few events a day
    dict(every=timedelta(minutes=5), days=3),           # not enough history
    dict(every=timedelta(minutes=5), protocol="https"), # only the proxy's records
    dict(every=timedelta(minutes=5), payload="demo"),
])
def test_no_alarm_without_a_learnt_rate(env, kw):
    db, sent = env
    _fill(db, **kw)
    _tick(NOW + timedelta(hours=12))
    assert not sent


def test_no_alarm_on_an_empty_instance(env):
    _tick(NOW)
    assert not env[1]


def test_one_past_outage_does_not_stretch_the_threshold(env):
    db, sent = env
    _fill(db, timedelta(minutes=5), days=5, last=NOW - timedelta(days=2))
    _fill(db, timedelta(minutes=5), days=1.5)
    _tick(NOW + timedelta(hours=2, minutes=1))
    assert len(sent) == 1


def _status(**kw):
    with open(honeypot_watch.STATUS_PATH, "w") as f:
        json.dump(kw, f)


def test_the_honeypots_own_report(env):
    _, sent = env
    now = NOW.timestamp()
    _status(ts=now, stuck_s=20, waiting=3, lost=0)
    _tick(NOW)
    assert not sent
    _status(ts=now, stuck_s=900, waiting=40, lost=0)
    _tick(NOW)
    assert len(sent) == 1 and honeypot_watch.finding()["status"] == "active"
    os.unlink(honeypot_watch.STATUS_PATH)               # unknown is not a recovery
    _tick(NOW + timedelta(minutes=1))
    assert len(sent) == 1 and honeypot_watch.finding()["status"] == "active"
    _status(ts=now + 120, stuck_s=0, waiting=0, lost=0)
    _tick(NOW + timedelta(minutes=2))
    assert len(sent) == 2 and honeypot_watch.finding()["status"] == "ok"
    assert honeypot_watch.finding()["message"] == texts.t("hp_delivery_ok_body")


def test_switching_the_split_off_ends_the_delivery_alarm(env, monkeypatch):
    db, sent = env
    _fill(db, timedelta(minutes=5))
    _status(ts=NOW.timestamp(), stuck_s=900, waiting=1, lost=0)
    _tick(NOW)
    monkeypatch.setattr(honeypot_watch.conf, "HONEYPOT_SOCKET", "")
    _tick(NOW + timedelta(minutes=1))
    assert honeypot_watch.finding()["status"] == "ok" and len(sent) == 2
    _tick(NOW + timedelta(hours=3))                         # silence is watched again
    assert honeypot_watch.finding()["status"] == "active" and len(sent) == 3


@pytest.mark.parametrize("content", ["", "[1]", "{\"ts\": \"x\"}", "[" * 3000, "{\"ts\": 1e999, \"stuck_s\": 1e999}"],
                         ids=["empty", "list", "text", "deep", "huge"])
def test_a_hostile_status_file_is_ignored(env, content):
    with open(honeypot_watch.STATUS_PATH, "w") as f:
        f.write(content)
    _tick(NOW)
    assert not env[1]


def test_status_file_that_is_a_pipe_does_not_block(env, tmp_path):
    os.mkfifo(honeypot_watch.STATUS_PATH)
    _tick(NOW)
    assert not env[1]


def test_sender_says_how_long_it_has_been_stuck(tmp_path, monkeypatch):
    clock = [1000.0]
    # the module's own clock only: the event loop needs the real one
    monkeypatch.setattr(honeypot_service, "time", SimpleNamespace(monotonic=lambda: clock[0], time=time.time))

    async def run():
        sender = honeypot_service.Sender(str(tmp_path / "nobody"))
        assert sender.status()["stuck_s"] == 0
        sender.put({"a": 1})
        clock[0] += 400
        assert (sender.status()["stuck_s"], sender.status()["waiting"]) == (400, 1)
        path = str(tmp_path / "s")
        server = await asyncio.start_unix_server(lambda r, w: None, path)
        sender.path = path
        task = asyncio.create_task(sender.run())
        await asyncio.sleep(0.2)
        task.cancel()
        server.close()
        assert sender.status()["stuck_s"] == 0
        out = str(tmp_path / "st.json")
        honeypot_service.write_status(out, sender.status())
        assert os.stat(out).st_mode & 0o777 == 0o644 and json.load(open(out))["waiting"] == 0

    asyncio.run(run())


@pytest.mark.parametrize("how", ["closed", "removed"])
def test_dead_event_socket_is_reopened_under_uvloop(env, monkeypatch, tmp_path, how):
    uvloop = pytest.importorskip("uvloop")
    _, sent = env
    monkeypatch.setattr(honeypot_ipc, "listening", LISTENING)
    path = str(tmp_path / "events.sock")
    monkeypatch.setattr(honeypot_watch.conf, "HONEYPOT_SOCKET", path)

    async def main():
        server = await honeypot_ipc.serve(None, path)
        await honeypot_watch.tick(None, now=NOW)
        assert not sent and honeypot_ipc.listening(path)
        if how == "closed":
            server.close()
        else:
            os.unlink(path)
        assert not honeypot_ipc.listening(path)
        await honeypot_watch.tick(None, now=NOW)
        assert len(sent) == 1 and honeypot_ipc.listening(path)
        client = socket.socket(socket.AF_UNIX)
        client.connect(path)
        client.close()

    uvloop.run(main())


def test_finding_goes_with_the_heartbeat_and_log_has_both_languages(env):
    db, _ = env
    _fill(db, timedelta(minutes=5))
    queue = asyncio.Queue()
    _tick(NOW + timedelta(hours=3), queue)
    ev = queue.get_nowait()
    assert set(ev["msg_i18n"]) == {"cs", "en"}
    assert honeypot_watch.finding()["plugin"] == "sentinel_alert_honeypot_watch"

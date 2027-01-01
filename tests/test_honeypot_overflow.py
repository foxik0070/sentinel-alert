"""Over the hourly limit of source addresses events are still recorded, but nothing is blocked automatically."""
import asyncio
import json

import honeypot
import honeypot_ipc
import playbooks
import runtime


def _message(ip, **kw):
    return json.dumps({"kind": "attack", "protocol": "ssh", "src_ip": ip, **kw}).encode()


def test_new_addresses_over_the_limit_are_recorded_and_marked(monkeypatch, capsys):
    published = []

    async def publish(*args, **kwargs):
        published.append((args[3], (kwargs.get("extra") or {}).get("no_block", False)))

    monkeypatch.setattr(honeypot, "_publish", publish)
    monkeypatch.setattr(honeypot_ipc, "MAX_ADDRESSES_PER_HOUR", 2)
    limits = honeypot_ipc._Limits()

    async def run():
        for ip in ("8.8.8.1", "8.8.8.2", "8.8.8.3", "8.8.8.4", "8.8.8.1"):
            assert await honeypot_ipc.handle_message(_message(ip), limits)

    asyncio.run(run())
    assert published == [("8.8.8.1", False), ("8.8.8.2", False), ("8.8.8.3", True), ("8.8.8.4", True), ("8.8.8.1", False)]
    assert capsys.readouterr().out.count("source addresses in an hour") == 1


def test_the_unblocked_ones_have_their_own_bounded_budget(monkeypatch):
    monkeypatch.setattr(honeypot_ipc, "MAX_ADDRESSES_PER_HOUR", 1)
    monkeypatch.setattr(honeypot_ipc, "MAX_UNBLOCKED_PER_MIN", 3)
    limits = honeypot_ipc._Limits()
    assert limits.admit("192.0.2.1")
    assert [limits.admit("192.0.2.2") for _ in range(3)] == [True, True, False]
    assert [limits.admit(f"192.0.2.{i}") for i in (3, 4)] == [True, False]
    assert limits.admit("192.0.2.1") and not limits.no_block       # the known one is not affected
    assert limits.count == 2


def test_a_marked_event_blocks_nothing_on_any_automatic_path(monkeypatch):
    blocked = []

    async def run():
        queue = asyncio.Queue()
        monkeypatch.setattr(runtime, "_broadcast_queue", queue)
        for source_flag in ({"no_block": True},) * 5:
            queue.put_nowait({"type": "attack", "source": "honeypot", "src_ip": "8.8.8.8", **source_flag})
        task = asyncio.ensure_future(runtime._broadcaster())
        await asyncio.sleep(0.3)
        task.cancel()

    for name, value in (("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home"), ("MIKROTIK_AUTO_BLOCK_THRESHOLD", 1),
                        ("THREATINTEL_AUTOBLOCK", True)):
        monkeypatch.setattr(runtime.conf, name, value)
    monkeypatch.setattr(runtime.conf, "router_blocking", lambda: True)
    monkeypatch.setattr(runtime.threatintel, "is_known_bad", lambda ip: True)
    monkeypatch.setattr(runtime.mikrotik, "block_ip", lambda *a: (blocked.append(a), (True, ""))[1])
    monkeypatch.setattr(runtime.alerts, "is_watched", lambda ip: False)
    monkeypatch.setattr(runtime.siem_export, "push", lambda ev: None)
    monkeypatch.setattr(playbooks, "load_rules", lambda: [{"name": "r", "match": {}, "actions": ["block"]}])
    monkeypatch.setitem(playbooks._cb, "block", runtime.playbook_block)
    asyncio.run(run())
    assert blocked == []

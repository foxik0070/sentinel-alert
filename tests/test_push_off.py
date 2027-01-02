"""[mikrotik] push = false: no SSH at all, a block is Alert's own record, which /feed/router serves."""
import subprocess

import pytest

import blocks
import conf
import mikrotik


@pytest.fixture(autouse=True)
def pull_only(monkeypatch, tmp_path):
    def no_ssh(*a, **k):
        raise AssertionError(f"SSH used: {a}")
    monkeypatch.setattr(subprocess, "run", no_ssh)
    monkeypatch.setattr(mikrotik, "_run", no_ssh)
    monkeypatch.setattr(mikrotik, "_queue_file", lambda: str(tmp_path / "block_queue.json"))
    monkeypatch.setattr(mikrotik, "IGNORE", ["9.9.9.0/24"])
    for name, value in (("MIKROTIK_PUSH", False), ("FEED_ROUTER", True), ("MIKROTIK_HOST", "")):
        monkeypatch.setattr(conf, name, value)


def _ips():
    return [b["ip"] for b in blocks.valid()]


def test_default_is_push_and_blocking_follows_the_host(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    assert not conf.router_blocking()
    monkeypatch.setattr(conf, "MIKROTIK_HOST", "192.0.2.1")
    assert conf.router_blocking()
    assert mikrotik.current() is mikrotik.data_store


def test_blocking_without_a_host():
    assert conf.router_blocking()


def test_block_is_recorded_and_listed():
    ok, out = mikrotik.block_ip("8.8.4.4", "sentinel-auto", "1w")
    assert ok and not mikrotik.already_blocked(out)
    data = mikrotik.current()
    assert data["connected"] and data["push"] is False and data["summary"] == {"blocked_ips": 1}
    e = data["lists"][0]
    assert (e["list"], e["address"], e["comment"], e["dynamic"]) == ("blocked_ips", "8.8.4.4", "sentinel-auto", False)
    assert 604790 <= blocks.duration(e["timeout"]) <= 604800 and e["creation_time"]


def test_second_block_keeps_the_time_and_permanent_replaces_it():
    mikrotik.block_ip("8.8.4.4", "c", "1h")
    ok, out = mikrotik.block_ip("8.8.4.4", "c", "4w")
    assert ok and mikrotik.already_blocked(out)
    assert blocks.duration(mikrotik.current()["lists"][0]["timeout"]) <= 3600
    assert mikrotik.block_ip("8.8.4.4", "sentinel-honeypot", "")[0]
    assert mikrotik.current()["lists"][0]["timeout"] == ""
    ok, out = mikrotik.block_ip("8.8.4.4", "c", "1w")              # a timed one must not shorten a permanent one
    assert ok and mikrotik.already_blocked(out) and blocks.valid()[0]["until"] == 0


def test_unblock_whitelist_and_expiry(monkeypatch):
    assert not mikrotik.block_ip("9.9.9.9", "c", "1w")[0]                  # whitelisted
    mikrotik.block_ip("8.8.4.4", "c", "1w")
    assert mikrotik.unblock_ip("8.8.4.4") == (True, "") and not _ips()
    mikrotik.block_ip("8.8.4.4", "c", "1m")
    later = blocks.time.time() + 120
    monkeypatch.setattr(blocks.time, "time", lambda: later)
    assert mikrotik.current()["lists"] == []


def test_address_the_router_list_cannot_take_is_refused():
    for ip in ("2001:4860::1", "192.168.1.5"):
        assert not mikrotik.block_ip(ip, "c", "1w")[0]
    assert mikrotik.block_ips_batch(["192.168.1.5"], "c", "1w")[0] == 0 and not _ips()


def test_batch():
    assert mikrotik.block_ips_batch(["8.8.4.4", "8.8.8.8", "9.9.9.9"], "sentinel-bulk", "4w") == (2, "")
    assert _ips() == ["8.8.4.4", "8.8.8.8"]


def test_neither_push_nor_pull(monkeypatch):
    monkeypatch.setattr(conf, "FEED_ROUTER", False)
    assert not conf.router_blocking()
    assert not mikrotik.block_ip("8.8.4.4", "c", "1w")[0] and not _ips()
    assert not mikrotik.current()["connected"]


def test_record_failure_is_a_failed_block(monkeypatch, tmp_path):
    monkeypatch.setattr(blocks, "DB_PATH", str(tmp_path / "missing" / "x.db"))
    assert not mikrotik.block_ip("8.8.4.4", "c", "1w")[0]
    assert not mikrotik.unblock_ip("8.8.4.4")[0]


def test_no_thread_no_rules_and_old_queue_dropped(monkeypatch, tmp_path):
    queue = tmp_path / "block_queue.json"
    queue.write_text('{"8.8.4.4": {"comment": "c", "timeout": "1w"}}')
    monkeypatch.setattr(mikrotik.threading, "Thread", lambda *a, **k: pytest.fail("thread started"))
    monkeypatch.setitem(mikrotik.data_store, "server", "")
    mikrotik.start("192.0.2.1", "u", "/nonexistent")
    assert not queue.exists() and mikrotik.pending_count() == 0
    assert mikrotik.toggle_rule("filter", 0, True)[0] is False


def test_old_permanent_honeypot_blocks_expire(monkeypatch):
    past = blocks.time.time() - 400 * 86400
    with monkeypatch.context() as earlier:
        earlier.setattr(blocks.time, "time", lambda: past)
        blocks.record(["8.8.4.4"], "sentinel-honeypot", 0)
    assert mikrotik.expire_permanent("sentinel-honeypot", 365) == ["8.8.4.4"] and not _ips()


def test_the_ssh_watch_is_off(monkeypatch, tmp_path):
    import router_watch
    monkeypatch.setattr(router_watch, "STATE_PATH", str(tmp_path / "watch.json"))
    sent = []
    monkeypatch.setattr(router_watch.alerts, "notify", lambda *a, **k: sent.append(a))
    for name, value in (("MIKROTIK_HOST", "192.0.2.1"), ("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home")):
        monkeypatch.setattr(conf, name, value)
    router_watch._save({"active": True, "cause": "connect"})
    router_watch.tick(None)
    assert len(sent) == 1 and "SSH" in router_watch.finding()["message"] and router_watch.finding()["status"] == "ok"


def test_back_to_push_keeps_the_older_blocks(monkeypatch):
    """Pushed blocks (seen) cleared from the router while push was off must not be taken for removed by hand."""
    blocks.record(["8.8.4.4"], "sentinel-honeypot", 0, seen=True)
    blocks.record(["8.8.8.8"], "sentinel-auto", 604800, seen=True)
    blocks.meta_set("adopted", True)
    now = blocks.time.time()
    blocks.meta_set("uptime", {"up": 1000, "at": now - 3600})
    mikrotik.start("192.0.2.1", "u", "/nonexistent")
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(mikrotik, "_run", lambda cmd, timeout=10: (True, "1h17m" if "uptime" in cmd else ""))
    for key, value in (("connected", False), ("lists", []), ("summary", {}), ("filter_rules", []), ("nat_rules", [])):
        monkeypatch.setitem(mikrotik.data_store, key, value)
    later = now + 60
    monkeypatch.setattr(mikrotik.time, "time", lambda: later)      # older than the 5 s grace for fresh records
    mikrotik.poll_once()
    assert _ips() == ["8.8.4.4", "8.8.8.8"]


def test_start_survives_an_unreadable_record(monkeypatch, tmp_path):
    monkeypatch.setattr(blocks, "DB_PATH", str(tmp_path / "missing" / "x.db"))
    monkeypatch.setitem(mikrotik.data_store, "server", "")
    mikrotik.start("", "u", "/nonexistent")

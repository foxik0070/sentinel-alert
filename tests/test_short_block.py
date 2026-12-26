"""A short block expires everywhere and never shortens a longer one."""
import time

import pytest

import blocks
import conf
import mikrotik

IP = "8.8.4.4"
REMOVE_SHORT = f'/ip firewall address-list remove [find list=blocked_ips address="{IP}" comment~"^short-"]'


@pytest.fixture
def record(tmp_path, monkeypatch):
    monkeypatch.setattr(blocks, "DB_PATH", str(tmp_path / "a.db"))
    monkeypatch.setattr(conf, "MIKROTIK_SHORT_BLOCK_SECONDS", 3600)
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    monkeypatch.setattr(mikrotik, "_pending", {})
    monkeypatch.setattr(mikrotik, "_save_queue", lambda: None)
    monkeypatch.setattr(mikrotik.threading, "Thread", lambda **k: type("T", (), {"start": lambda self: None})())
    return lambda: {b["ip"]: (b["comment"], round(b["until"] - time.time()) if b["until"] else 0) for b in blocks.valid()}


def _router(monkeypatch, answer=(True, "")):
    sent = []
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(mikrotik, "_run", lambda cmd, **k: (sent.append(cmd), answer)[1])
    return sent


def _pull(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", False)
    monkeypatch.setattr(conf, "FEED_ROUTER", True)


def test_shortened():
    assert mikrotik.shortened("sentinel-honeypot", "") == ("short-sentinel-honeypot", "1h")
    assert mikrotik.shortened("sentinel-threatintel", "4w") == ("short-sentinel-threatintel", "1h")
    assert mikrotik.shortened("sentinel-auto", "30m") == ("sentinel-auto", "30m")        # already shorter


def test_the_short_time_is_configurable(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_SHORT_BLOCK_SECONDS", 600)
    assert mikrotik.shortened("c", "1w") == ("short-c", "10m")


@pytest.mark.parametrize("longer", [("sentinel-manual", "1w"), ("sentinel-honeypot", "")], ids=["timed", "permanent"])
def test_a_short_block_does_not_touch_a_longer_one(record, monkeypatch, longer):
    _pull(monkeypatch)
    assert mikrotik.block_ip(IP, *longer)[0]
    before = record()[IP]
    ok, out = mikrotik.block_ip(IP, "short-x", "1h")
    assert ok and mikrotik.already_blocked(out) and record()[IP] == before


def test_a_short_block_over_ssh_keeps_the_longer_record_even_without_the_router(record, monkeypatch):
    _router(monkeypatch, (False, "no route"))
    mikrotik.block_ip(IP, "sentinel-manual", "1w")
    mikrotik.block_ip(IP, "short-x", "1h")
    assert record()[IP][0] == "sentinel-manual"
    assert mikrotik._pending[IP]["timeout"] == "1w"


@pytest.mark.parametrize("batch", [False, True], ids=["single", "batch"])
def test_a_longer_block_replaces_a_short_one(record, monkeypatch, batch):
    sent = _router(monkeypatch)
    mikrotik.block_ip(IP, "short-x", "1h")
    assert "remove" not in sent[0]
    if batch:
        assert mikrotik.block_ips_batch([IP], "sentinel-bulk", "1w") == (1, "")
    else:
        assert mikrotik.block_ip(IP, "sentinel-manual", "1w")[0]
    assert sent[1].startswith(REMOVE_SHORT) and "address-list add " in sent[1]
    assert record()[IP][1] > 600000


def test_a_longer_block_replaces_a_short_one_in_the_routers_own_list(record, monkeypatch):
    _pull(monkeypatch)
    mikrotik.block_ip(IP, "short-x", "1h")
    ok, out = mikrotik.block_ip(IP, "sentinel-threatintel", "4w")
    assert ok and not mikrotik.already_blocked(out)                  # it is a new block
    assert record()[IP][0] == "sentinel-threatintel" and record()[IP][1] > 2000000
    assert blocks.meta_get("renew") == 1


def test_a_queued_short_block_does_not_outlive_its_hour(record, monkeypatch):
    _router(monkeypatch, (False, "no route"))
    mikrotik.block_ip(IP, "short-x", "1h")
    sent = _router(monkeypatch)
    mikrotik._pending[IP]["ts"] -= 1800
    assert mikrotik.retry_pending() == 1
    assert 1790 <= blocks.duration(sent[0].rsplit("timeout=", 1)[1]) <= 1800
    _router(monkeypatch, (False, "no route"))
    mikrotik.block_ip(IP, "short-x", "1h")
    sent = _router(monkeypatch)
    mikrotik._pending[IP]["ts"] -= 3601
    assert mikrotik.retry_pending() == 0 and sent == [] and IP not in mikrotik._pending


def test_it_expires_in_the_record_the_list_and_the_ui(record, monkeypatch):
    from routes import feed as rfeed
    _pull(monkeypatch)
    monkeypatch.setattr(rfeed, "_is_public_ip", lambda ip: True)
    monkeypatch.setattr(rfeed, "_auto_block_ignored", lambda ip: False)
    monkeypatch.setattr(rfeed, "_snapshots", {})
    mikrotik.block_ip(IP, "short-x", "1h")
    now = time.time()
    version, rows = rfeed._snapshot("")
    assert [ip for ip, _ in rows] == [IP] and [e["address"] for e in mikrotik.current()["lists"]] == [IP]
    monkeypatch.setattr(time, "time", lambda: now + 3601)
    assert blocks.valid() == [] and mikrotik.current()["lists"] == []
    # a page of a version taken before the expiry does not hand the address out again
    monkeypatch.setattr(rfeed, "_router_token", lambda request, conn: ({"id": 1}, None))
    monkeypatch.setattr(rfeed, "_db", lambda: type("C", (), {"close": lambda self: None})())
    request = type("R", (), {"query_params": {"v": version}})()
    assert rfeed.router_page(request).body.decode().split("\n")[1:] == ["END 0"]


def test_replacing_a_short_block_makes_the_router_renew_its_timeouts(record, monkeypatch):
    """The router's script writes the timeout of an entry it has only when the second part of the version changes."""
    from routes import feed as rfeed
    _pull(monkeypatch)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)
    mikrotik.block_ip(IP, "short-x", "1h")
    before = rfeed._current_version().split("-")[1]
    mikrotik.block_ip(IP, "sentinel-manual", "1w")
    after = rfeed._current_version()
    assert after.split("-")[1] != before and rfeed._VERSION.fullmatch(after)


def test_the_configured_time_is_limited(tmp_path):
    import subprocess
    import sys
    for given, taken in (("", 3600), ("10", 60), ("999999999", 86400), ("1800", 1800)):
        out = subprocess.run([sys.executable, "-c", "import conf; print(conf.MIKROTIK_SHORT_BLOCK_SECONDS)"],
                             env={"PATH": "/usr/bin:/bin", "SENTINEL_MIKROTIK_SHORT_BLOCK_SECONDS": given},
                             capture_output=True, text=True, check=True).stdout
        assert int(out.split()[-1]) == taken

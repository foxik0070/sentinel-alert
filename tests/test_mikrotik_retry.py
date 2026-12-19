"""A block that could not reach the router is not lost: it waits in a queue and is sent when the router answers again."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import mikrotik


def _fresh(monkeypatch, tmp_path, run):
    monkeypatch.setattr(mikrotik, "_run", run)
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24"])
    monkeypatch.setattr(mikrotik, "_queue_file", lambda: str(tmp_path / "block_queue.json"))
    monkeypatch.setattr(mikrotik, "_pending", {})


def _down(cmd, timeout=10):
    return False, "ssh: connect to host: timed out"


def _up(sent):
    def run(cmd, timeout=10):
        sent.append(cmd)
        return True, ""
    return run


def test_a_block_that_could_not_be_sent_is_queued(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    ok, why = mikrotik.block_ip("203.0.113.5", "sentinel-auto", "1w")
    assert not ok and "timed out" in why
    assert list(mikrotik._pending) == ["203.0.113.5"]
    assert mikrotik.pending_count() == 1


def test_refusals_and_router_errors_are_not_queued(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, lambda cmd, timeout=10: (True, "failure: bad argument"))
    assert not mikrotik.block_ip("203.0.113.5")[0]                       # the router answered with an error: retrying will not help
    assert not mikrotik.block_ip("198.51.100.9")[0]                      # protected
    assert not mikrotik.block_ip("not-an-ip")[0]
    assert mikrotik._pending == {}


def test_the_queue_is_sent_when_the_router_is_back(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    mikrotik.block_ip("203.0.113.5", "sentinel-auto", "1w")
    mikrotik.block_ip("203.0.113.6", "sentinel-honeypot", "")
    sent = []
    monkeypatch.setattr(mikrotik, "_run", _up(sent))
    assert mikrotik.retry_pending() == 2
    assert mikrotik._pending == {} and len(sent) == 2
    assert 'comment="sentinel-honeypot"' in " ".join(sent) and "timeout=1w" in " ".join(sent)


def test_a_failed_retry_keeps_the_entry_and_its_first_time(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    first = mikrotik._pending["203.0.113.5"]["ts"]
    time.sleep(0.01)
    assert mikrotik.retry_pending() == 0
    assert mikrotik._pending["203.0.113.5"]["ts"] == first


def test_old_entries_are_dropped_and_the_queue_is_bounded(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    mikrotik._pending["203.0.113.5"] = {"comment": "c", "timeout": "1w", "ts": time.time() - 25 * 3600}
    sent = []
    monkeypatch.setattr(mikrotik, "_run", _up(sent))
    mikrotik.retry_pending()
    assert mikrotik._pending == {} and sent == []                       # too old to matter, nothing sent
    for i in range(mikrotik.QUEUE_MAX + 20):
        mikrotik._queue_add("203.0.113.%d" % (i % 250), "c", "1w") if i < 250 else mikrotik._queue_add("192.0.2.%d" % (i - 250), "c", "1w")
    assert len(mikrotik._pending) <= mikrotik.QUEUE_MAX


def test_the_queue_survives_a_restart(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    assert json.load(open(str(tmp_path / "block_queue.json")))["203.0.113.5"]["timeout"] == "1w"
    monkeypatch.setattr(mikrotik, "_pending", {})
    mikrotik._load_queue()
    assert "203.0.113.5" in mikrotik._pending


def test_a_batch_that_could_not_be_sent_queues_every_address(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    n, err = mikrotik.block_ips_batch(["203.0.113.5", "203.0.113.6", "198.51.100.1"], "sentinel-geo", "4w")
    assert n == 0 and set(mikrotik._pending) == {"203.0.113.5", "203.0.113.6"}


def test_a_later_manual_unblock_removes_the_queued_block(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path, _down)
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    monkeypatch.setattr(mikrotik, "_run", _up([]))
    mikrotik.unblock_ip("203.0.113.5")
    assert mikrotik._pending == {}

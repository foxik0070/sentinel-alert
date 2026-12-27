"""A router reboot drops timed address-list entries: Alert notices it and sends the still valid blocks again."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import blocks
import mikrotik


class Router:
    """A fake RouterOS: an address list and an uptime."""

    def __init__(self):
        self.entries = {}          # ip -> static?
        self.uptime = 1000
        self.sent = []
        self.down = False

    def run(self, cmd, timeout=10):
        if self.down:
            return False, "ssh: connect to host: timed out"
        self.sent.append(cmd)
        if "resource get uptime" in cmd:
            h, rest = divmod(self.uptime, 3600)
            return True, f"{h:02d}:{rest // 60:02d}:{rest % 60:02d}\n"
        if "print detail" in cmd:
            if "address-list" not in cmd:
                return True, ""
            out = ""
            for n, (ip, static) in enumerate(self.entries.items()):
                out += (f" {n} {' ' if static else 'D'} ;;; sentinel-auto\n      list=blocked_ips address={ip} "
                        f"creation-time=2026-12-24 10:00:00{'' if static else ' timeout=6d23h59m'}\n\n")
            return True, out
        for line in cmd.replace("; /ip", "\n/ip").splitlines():
            ip = line.split('address="')[1].split('"')[0]
            if " add " in line:
                self.entries[ip] = "timeout=" not in line
            else:
                self.entries.pop(ip, None)
        return True, ""

    def reboot(self):
        self.entries = {ip: s for ip, s in self.entries.items() if s}
        self.uptime = 20


@pytest.fixture
def env(monkeypatch, tmp_path):
    router, clock = Router(), [1_000_000.0]
    monkeypatch.setattr(mikrotik, "_run", router.run)
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    monkeypatch.setattr(mikrotik, "_pending", {})
    monkeypatch.setattr(mikrotik, "_queue_file", lambda: str(tmp_path / "queue.json"))
    monkeypatch.setattr(mikrotik.time, "time", lambda: clock[0])

    def cycle(n=1):
        for _ in range(n):
            clock[0] += 30
            router.uptime += 30
            mikrotik.poll_once()

    cycle()                        # the first poll only learns the uptime
    return router, clock, cycle


def _adds(router):
    return [line for c in router.sent for line in c.splitlines() if "address-list add " in line]


def test_after_a_reboot_the_timed_blocks_return_with_the_remaining_time(env):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "sentinel-auto", "1w")
    mikrotik.block_ip("203.0.113.6", "sentinel-honeypot", "")          # permanent: the router keeps it itself
    cycle(2)
    router.reboot()
    router.sent.clear()
    clock[0] += 86400
    router.uptime = 20
    cycle(3)
    assert set(router.entries) == {"203.0.113.5", "203.0.113.6"}
    adds = _adds(router)
    assert len(adds) == 1 and 'address="203.0.113.5"' in adds[0]
    seconds = blocks.duration(adds[0].split("timeout=")[1])
    assert 5 * 86400 < seconds < 6 * 86400 + 1


def test_without_a_reboot_nothing_is_sent_again(env):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    router.sent.clear()
    cycle(5)
    assert not _adds(router)


def test_an_entry_removed_on_the_router_stays_removed(env):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    cycle(2)
    router.entries.clear()                      # the router's admin unblocked it
    cycle(2)
    router.reboot()
    router.sent.clear()
    cycle(3)
    assert not _adds(router) and not blocks.valid(clock[0])


def test_unblocked_whitelisted_and_expired_are_not_restored(env, monkeypatch):
    router, clock, cycle = env
    for ip, t in (("203.0.113.5", "1w"), ("203.0.113.6", "1w"), ("203.0.113.7", "1h")):
        mikrotik.block_ip(ip, "c", t)
    cycle(2)
    mikrotik.unblock_ip("203.0.113.5")
    monkeypatch.setattr(mikrotik, "IGNORE", ["203.0.113.6"])
    router.reboot()
    router.sent.clear()
    clock[0] += 7200
    router.uptime = 20
    cycle(3)
    assert not _adds(router)


def test_a_reboot_during_an_outage_of_alert_is_noticed_by_the_elapsed_time(env):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    cycle()
    router.reboot()
    clock[0] += 3 * 86400
    router.uptime = 2 * 86400                   # longer than the last one seen
    cycle(3)
    assert "203.0.113.5" in router.entries


def test_restore_is_batched_and_survives_an_unreachable_router(env):
    router, clock, cycle = env
    ips = [f"203.0.113.{i}" for i in range(1, 251)]
    assert mikrotik.block_ips_batch(ips, "sentinel-bulk", "4w")[0] == 250
    cycle(2)
    router.reboot()
    cycle()                                     # noticed
    router.down = True
    cycle(2)
    router.down = False
    router.sent.clear()
    cycle(2)
    assert len(router.entries) == 250
    assert all(len(c.splitlines()) <= mikrotik.RESTORE_BATCH for c in router.sent)


def test_refused_restores_give_up_but_keep_the_record(env, monkeypatch):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    cycle()
    router.reboot()
    cycle()
    real = router.run
    tries = []

    def refuse(cmd, timeout=10):
        if "address-list add " in cmd:
            tries.append(cmd)
            return True, "failure: not enough permissions"
        return real(cmd, timeout)

    monkeypatch.setattr(mikrotik, "_run", refuse)
    cycle(10)
    assert len(tries) == mikrotik.RESTORE_TRIES
    assert [b["ip"] for b in blocks.valid(clock[0])] == ["203.0.113.5"]


def test_entries_already_on_the_router_are_adopted_once(env):
    router, clock, cycle = env
    blocks.meta_set("adopted", None)
    router.entries = {"203.0.113.5": False, "203.0.113.6": True}
    cycle()
    got = {b["ip"]: b["until"] for b in blocks.valid(clock[0])}
    assert got["203.0.113.6"] == 0 and 6 * 86400 < got["203.0.113.5"] - clock[0] < 7 * 86400


def test_an_unreadable_uptime_changes_nothing(env, monkeypatch):
    router, clock, cycle = env
    mikrotik.block_ip("203.0.113.5", "c", "1w")
    cycle()
    real = router.run
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (False, "x") if "uptime" in c else real(c, timeout))
    router.entries.clear()
    cycle(3)
    assert blocks.valid(clock[0])


def test_durations():
    for text, sec in (("1w2d3h4m5s", 788645), ("1w2d03:04:05", 788645), ("00:00:20", 20), ("4w", 2419200), ("1h1d", 90000), ("90m", 5400), ("1w;reboot", None),
                      ("", None), ("never", None)):
        assert blocks.duration(text) == sec, text

"""A flood of slow connections must not exhaust the process's file descriptors: the honeypot, the web
interface and the ssh calls that block attackers share them (found by a load test in the security audit)."""
import asyncio
import time

import pytest

import honeypot


@pytest.fixture(autouse=True)
def _reset():
    honeypot._active = 0
    honeypot._per_ip.clear()
    honeypot._dropped = 0
    yield
    honeypot._active = 0
    honeypot._per_ip.clear()


def test_per_address_limit():
    ip = "198.51.100.1"
    assert all(honeypot._admit(ip) for _ in range(honeypot.MAX_PER_IP))
    assert honeypot._admit(ip) is False
    assert honeypot._admit("198.51.100.2") is True          # another address is not affected
    honeypot._release(ip)
    assert honeypot._admit(ip) is True                      # a freed slot is reusable


def test_global_limit(monkeypatch):
    monkeypatch.setattr(honeypot, "MAX_CONCURRENT", 5)
    assert all(honeypot._admit(f"203.0.113.{i}") for i in range(5))
    assert honeypot._admit("203.0.113.99") is False
    assert honeypot._dropped == 1


def test_release_is_balanced_and_never_negative():
    honeypot._release("198.51.100.7")                        # release without admit must not go below zero
    assert honeypot._active == 0 and "198.51.100.7" not in honeypot._per_ip
    honeypot._admit("198.51.100.7"); honeypot._release("198.51.100.7")
    assert honeypot._active == 0 and honeypot._per_ip == {}


class _W:
    def __init__(self, ip):
        self.ip, self.closed = ip, False

    def get_extra_info(self, _):
        return (self.ip, 4444)

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass

    def write(self, _):
        pass

    async def drain(self):
        pass


def test_connection_over_the_limit_is_closed_without_processing(monkeypatch):
    called = []

    async def fake_session(*a, **k):
        called.append(1)

    monkeypatch.setattr(honeypot, "_session", fake_session)
    monkeypatch.setattr(honeypot, "MAX_PER_IP", 1)
    honeypot._per_ip["198.51.100.9"] = 1                     # one session already running from this address
    w = _W("198.51.100.9")
    asyncio.run(honeypot._handle(None, w, "ssh", 2222, b""))
    assert w.closed and not called


def test_slot_is_released_even_when_the_session_fails(monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(honeypot, "_session", boom)
    with pytest.raises(RuntimeError):
        asyncio.run(honeypot._handle(None, _W("198.51.100.5"), "ssh", 2222, b""))
    assert honeypot._active == 0 and honeypot._per_ip == {}


@pytest.mark.parametrize("value", [b"." + b"a" * 64000 + b"!", b"a." * 32000 + b"!", b".1a-" * 16000 + b"!", b"\t" * 64000, b"\r\nHost:." * 7000, b":" * 64000])
def test_no_host_header_stops_the_trap(value):
    head = b"GET / HTTP/1.1\r\nAccept-Language: a\r\nAccept-Encoding: b\r\nHost:"
    started = time.process_time()
    honeypot._from_browser(head + value + b"\r\n\r\n")
    assert time.process_time() - started < 0.2


def test_hosts_given_by_name():
    head = b"GET / HTTP/1.1\r\nAccept-Language: a\r\nAccept-Encoding: b\r\nHost:"
    for host in (b" example.org", b"a.b1:8080 ", b"example.org.", b"192.0.2.x1", b" -.a"):
        assert honeypot._from_browser(head + host + b"\r\n\r\n"), host
    for host in (b" 192.0.2.1", b"192.0.2.1:80", b"localhost", b"", b"ex_ample.org", b"[2001:db8::1]:80", b"example.org:", b"a.b.1", b"x" * 300 + b".org"):
        assert not honeypot._from_browser(head + host + b"\r\n\r\n"), host

"""Listen addresses given as interface names (web interface and honeypot)."""
import socket

import pytest

import conf
import netbind


def test_resolver_accepts_address_interface_and_falls_back():
    assert netbind.resolve("127.0.0.1") == "127.0.0.1" and netbind.resolve("lo") == "127.0.0.1"
    log = []
    assert netbind.listen_address("nosuchiface0", log=log.append) == "127.0.0.1" and log
    good, bad = netbind.resolve_all("lo, 0.0.0.0, nosuchiface0")
    assert good == ["127.0.0.1", "0.0.0.0"] and bad[0][0] == "nosuchiface0"


def test_real_interface_resolves():
    for _i, n in socket.if_nameindex():
        if n == "lo":
            continue
        try:
            expected = netbind._interface_ipv4(n)
        except OSError:
            continue
        assert netbind.resolve(n) == expected
        return
    pytest.skip("no interface with an IPv4 address")


def test_no_config_file_means_loopback_but_an_existing_one_keeps_the_old_default(tmp_path, monkeypatch):
    import importlib
    monkeypatch.delenv("SENTINEL_SERVER_HOST", raising=False)
    monkeypatch.setenv("SENTINEL_CONF", str(tmp_path / "missing.conf"))
    fresh = importlib.reload(conf)
    assert fresh.SERVER_HOST == "127.0.0.1"
    existing = tmp_path / "a.conf"; existing.write_text("[server]\nport = 5056\n")
    monkeypatch.setenv("SENTINEL_CONF", str(existing))
    assert importlib.reload(conf).SERVER_HOST == "0.0.0.0"
    monkeypatch.undo()
    importlib.reload(conf)


def test_honeypot_accepts_a_list_of_hosts():
    import asyncio, honeypot

    async def go():
        q = asyncio.Queue()
        servers = await honeypot.start(q, host=["127.0.0.1"], ssh_port=0, http_port=0)
        ports = [s.sockets[0].getsockname() for s in servers]
        for s in servers:
            s.close()
        return ports
    ports = asyncio.run(go())
    assert all(p[0] == "127.0.0.1" for p in ports)

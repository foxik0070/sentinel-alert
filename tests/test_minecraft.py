"""The Minecraft decoy: server list ping and login are answered with fixed texts, input is bounded."""
import asyncio
import json

import honeypot


class _Writer:
    def __init__(self):
        self.out = b""

    def write(self, b):
        self.out += b

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass

    def get_extra_info(self, k):
        return ("8.8.8.8", 1234)


def _handshake(state, host=b"mc.example.org"):
    body = honeypot._mc_varint(765) + honeypot._mc_varint(len(host)) + host + (25565).to_bytes(2, "big")
    return honeypot._mc_packet(0, body + honeypot._mc_varint(state))


def _run(monkeypatch, data, eof=True):
    seen, writer = [], _Writer()

    async def record(protocol, port, src_ip, text, creds, ja3=""):
        seen.append((protocol, port, src_ip, creds))

    monkeypatch.setattr(honeypot, "_record", record)
    monkeypatch.setattr(honeypot, "READ_TIMEOUT", 0.3)

    async def run():
        r = asyncio.StreamReader()
        r.feed_data(data)
        if eof:
            r.feed_eof()
        await honeypot._handle(r, writer, "minecraft", 25565, None)

    asyncio.run(run())
    assert len(seen) == 1 and seen[0][:3] == ("minecraft", 25565, "8.8.8.8")
    return writer.out, seen[0][3]


def _unpack(out):
    packets, p = [], 0
    while p < len(out):
        n, p = honeypot._varint(out, p)
        packets.append(out[p:p + n])
        p += n
    return packets


def test_registered():
    assert honeypot.EXTRA_SERVICES["minecraft"] == (25565, None)


def test_server_list_ping(monkeypatch):
    ping = honeypot._mc_packet(1, b"12345678")
    out, creds = _run(monkeypatch, _handshake(1) + honeypot._mc_packet(0, b"") + ping, eof=False)
    status, pong = _unpack(out)
    n, p = honeypot._varint(status, 1)
    assert json.loads(status[p:p + n])["version"]["protocol"] == 765
    assert pong == b"\x0112345678"
    assert creds == "mc=status | mc_proto=765 | mc_host=mc.example.org"


def test_login_records_the_name_and_refuses(monkeypatch):
    login = honeypot._mc_packet(0, honeypot._mc_string("Steve | cmd=x]") + b"\x00" * 16)
    out, creds = _run(monkeypatch, _handshake(2) + login, eof=False)
    assert b"white-listed" in out and "Steve" not in out.decode("latin-1")
    assert creds.endswith("mc_user=Steve  cmd=x")        # no forged entry, no closing bracket


def test_legacy_ping(monkeypatch):
    out, creds = _run(monkeypatch, b"\xfe\x01")
    assert out[0] == 0xFF and creds == "mc=legacy-ping"


def test_rubbish_is_recorded_and_not_answered(monkeypatch):
    for data in (b"GET / HTTP/1.1\r\n\r\n", b"\xff\xff\xff\xff\xff\xff", b"\x00", b"", honeypot._mc_varint(10 ** 6) + b"x" * 9000,
                 _handshake(1)[:3], honeypot._mc_packet(0, b"\xff\xff\xff\xff\xff")):
        out, creds = _run(monkeypatch, data)
        assert out == b"" and "mc=status" not in creds, data[:20]


def test_private_addresses_are_not_answered(monkeypatch):
    monkeypatch.setattr(_Writer, "get_extra_info", lambda self, k: ("192.168.1.5", 1))
    writer = _Writer()
    asyncio.run(honeypot._handle(None, writer, "minecraft", 25565, None))
    assert writer.out == b""

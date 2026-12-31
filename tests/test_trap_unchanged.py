"""What an attacker sees of the trap: every byte of the banners and answers, against the recorded ones of 2026.12.093.

A measurement compares how attackers react, so a change of the texts has to be a decision, never a side effect.
"""
import asyncio
import hashlib

import conf
import honeypot
import pytest

INPUTS = {
    "nothing": [b""],
    "text": [b"USER a\r\nPASS b~1\r\n"],
    "http": [b"GET / HTTP/1.1\r\nHost: example.org\r\nAccept-Language: a\r\nAccept-Encoding: b\r\n\r\n"],
    "help": [b"GET /recover HTTP/1.1\r\nHost: example.org\r\n\r\n"],
    "wrong": [b"POST /recover/up HTTP/1.1\r\n\r\n"],
    "ping": [honeypot._mc_packet(0, honeypot._mc_varint(765) + honeypot._mc_string("example.org") + b"\x63\xdd\x01"), honeypot._mc_packet(0, b""),
             honeypot._mc_packet(1, b"12345678")],
    "join": [honeypot._mc_packet(0, honeypot._mc_varint(765) + honeypot._mc_string("example.org") + b"\x63\xdd\x02"),
             honeypot._mc_packet(0, honeypot._mc_string("Steve"))],
    "old ping": [b"\xfe\x01"],
    "binary": [b"\x03\x00\x00\x13\x0e\xe0\x00\x00"],
    "long": [b"a" * 4096, b"b" * 4096],
}
BEFORE = {
    "ssh": {"nothing": "831aa737ceaf15cb", "text": "831aa737ceaf15cb", "http": "831aa737ceaf15cb", "help": "831aa737ceaf15cb", "wrong": "831aa737ceaf15cb", "ping": "831aa737ceaf15cb", "join": "831aa737ceaf15cb", "old ping": "831aa737ceaf15cb", "binary": "831aa737ceaf15cb", "long": "831aa737ceaf15cb"},
    "http": {"nothing": "000cd53f6111de63", "text": "000cd53f6111de63", "http": "000cd53f6111de63", "help": "78440a4ad0273626", "wrong": "566b9751b48872b5", "ping": "000cd53f6111de63", "join": "000cd53f6111de63", "old ping": "000cd53f6111de63", "binary": "000cd53f6111de63", "long": "000cd53f6111de63"},
    "ftp": {"nothing": "734345dccc98ae60", "text": "734345dccc98ae60", "http": "734345dccc98ae60", "help": "734345dccc98ae60", "wrong": "734345dccc98ae60", "ping": "734345dccc98ae60", "join": "734345dccc98ae60", "old ping": "734345dccc98ae60", "binary": "734345dccc98ae60", "long": "734345dccc98ae60"},
    "telnet": {"nothing": "afb942e967980a97", "text": "afb942e967980a97", "http": "afb942e967980a97", "help": "afb942e967980a97", "wrong": "afb942e967980a97", "ping": "afb942e967980a97", "join": "afb942e967980a97", "old ping": "afb942e967980a97", "binary": "afb942e967980a97", "long": "afb942e967980a97"},
    "smtp": {"nothing": "940f6d56be59254c", "text": "940f6d56be59254c", "http": "940f6d56be59254c", "help": "940f6d56be59254c", "wrong": "940f6d56be59254c", "ping": "940f6d56be59254c", "join": "940f6d56be59254c", "old ping": "940f6d56be59254c", "binary": "940f6d56be59254c", "long": "940f6d56be59254c"},
    "rdp": {"nothing": "73f7ee961eb86a3b", "text": "73f7ee961eb86a3b", "http": "73f7ee961eb86a3b", "help": "73f7ee961eb86a3b", "wrong": "73f7ee961eb86a3b", "ping": "73f7ee961eb86a3b", "join": "73f7ee961eb86a3b", "old ping": "73f7ee961eb86a3b", "binary": "73f7ee961eb86a3b", "long": "73f7ee961eb86a3b"},
    "smb": {"nothing": "73f7ee961eb86a3b", "text": "73f7ee961eb86a3b", "http": "73f7ee961eb86a3b", "help": "73f7ee961eb86a3b", "wrong": "73f7ee961eb86a3b", "ping": "73f7ee961eb86a3b", "join": "73f7ee961eb86a3b", "old ping": "73f7ee961eb86a3b", "binary": "73f7ee961eb86a3b", "long": "73f7ee961eb86a3b"},
    "vnc": {"nothing": "6773d5622a30ba89", "text": "6773d5622a30ba89", "http": "6773d5622a30ba89", "help": "6773d5622a30ba89", "wrong": "6773d5622a30ba89", "ping": "6773d5622a30ba89", "join": "6773d5622a30ba89", "old ping": "6773d5622a30ba89", "binary": "6773d5622a30ba89", "long": "6773d5622a30ba89"},
    "mysql": {"nothing": "3c91cf4e94a91ef7", "text": "3c91cf4e94a91ef7", "http": "3c91cf4e94a91ef7", "help": "3c91cf4e94a91ef7", "wrong": "3c91cf4e94a91ef7", "ping": "3c91cf4e94a91ef7", "join": "3c91cf4e94a91ef7", "old ping": "3c91cf4e94a91ef7", "binary": "3c91cf4e94a91ef7", "long": "3c91cf4e94a91ef7"},
    "redis": {"nothing": "7d8ed1ee5f81eef4", "text": "7d8ed1ee5f81eef4", "http": "7d8ed1ee5f81eef4", "help": "7d8ed1ee5f81eef4", "wrong": "7d8ed1ee5f81eef4", "ping": "7d8ed1ee5f81eef4", "join": "7d8ed1ee5f81eef4", "old ping": "7d8ed1ee5f81eef4", "binary": "7d8ed1ee5f81eef4", "long": "7d8ed1ee5f81eef4"},
    "minecraft": {"nothing": "73f7ee961eb86a3b", "text": "73f7ee961eb86a3b", "http": "73f7ee961eb86a3b", "help": "73f7ee961eb86a3b", "wrong": "73f7ee961eb86a3b", "ping": "d0b11250c87e60ab", "join": "2eeb8254d859963b", "old ping": "8e766cbcc32da03d", "binary": "73f7ee961eb86a3b", "long": "73f7ee961eb86a3b"},
}


class Peer:
    def __init__(self, chunks):
        self.chunks, self.out = list(chunks), []

    async def read(self, n):
        return self.chunks.pop(0)[:n] if self.chunks else b""

    def write(self, data):
        self.out.append(bytes(data))

    async def drain(self):
        pass

    def close(self):
        self.out.append(b"<close>") if self.out[-1:] != [b"<close>"] else None

    async def wait_closed(self):
        pass

    def get_extra_info(self, name):
        return ("45.33.0.9", 40000)


def seen(service, chunks):
    peer = Peer(chunks)
    port, banner = {"ssh": (2222, honeypot.SSH_BANNER), "http": (8080, honeypot.HTTP_RESPONSE), **honeypot.EXTRA_SERVICES}[service]
    honeypot.maze._players.clear()
    asyncio.run(honeypot._handle(peer, peer, service, port, banner))
    return peer.out


@pytest.mark.parametrize("service", ["ssh", "http", *honeypot.EXTRA_SERVICES])
def test_every_byte_of_every_service_is_the_same(service, monkeypatch):
    monkeypatch.setattr(honeypot, "_forward", lambda message: None)
    monkeypatch.setattr(conf, "HONEYPOT_MAZE", True)
    got = {name: hashlib.sha256(repr(seen(service, chunks)).encode()).hexdigest()[:16] for name, chunks in INPUTS.items()}
    assert got == BEFORE[service]

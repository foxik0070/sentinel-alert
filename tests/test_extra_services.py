"""More fake services (VNC, MySQL, Redis): they answer like the real thing and every session is recorded."""
import asyncio

import honeypot


def test_new_services_are_registered_with_unique_ports():
    for name in ("vnc", "mysql", "redis"):
        assert name in honeypot.EXTRA_SERVICES
    ports = [p for p, _ in honeypot.EXTRA_SERVICES.values()]
    assert len(ports) == len(set(ports))
    assert honeypot.EXTRA_SERVICES["vnc"][0] == 5900
    assert honeypot.EXTRA_SERVICES["mysql"][0] == 3306
    assert honeypot.EXTRA_SERVICES["redis"][0] == 6379


def test_banners_look_right():
    assert honeypot.VNC_BANNER == b"RFB 003.008\n"
    g = honeypot.MYSQL_BANNER
    assert int.from_bytes(g[:3], "little") == len(g) - 4 and g[3] == 0      # packet length + sequence 0
    assert g[4] == 10 and b"8.0." in g                                     # protocol 10, a version string
    assert honeypot.REDIS_BANNER.startswith(b"-NOAUTH")


def test_mysql_login_name_is_extracted():
    # client handshake response: 4 capability + 4 max packet + 1 charset + 23 zero bytes, then the user name
    body = b"\x85\xa6\x3f\x20" + b"\x00\x00\x00\x40" + b"\x21" + b"\x00" * 23 + b"admin\x00"
    pkt = len(body).to_bytes(3, "little") + b"\x01" + body
    assert honeypot._mysql_user(pkt) == "admin"
    assert honeypot._mysql_user(b"GET / HTTP/1.1\r\n") == ""


def test_session_over_a_socket_is_recorded(monkeypatch):
    seen = []

    async def fake_record(protocol, port, src_ip, text, creds, ja3=""):
        seen.append((protocol, port))

    monkeypatch.setattr(honeypot, "_record", fake_record)
    monkeypatch.setattr(honeypot, "_is_private", lambda ip: False)
    monkeypatch.setattr(honeypot.ipaddress, "ip_address", lambda ip: type("A", (), {"is_private": False, "is_loopback": False, "is_link_local": False})())

    async def run():
        srvs = await honeypot.start(asyncio.Queue(), ssh_port=0, http_port=0, host="127.0.0.1", extra=[])
        for s in srvs:
            s.close()
        # direct handler call with a fake stream pair
        r = asyncio.StreamReader()
        r.feed_data(b"AUTH x\r\n")
        r.feed_eof()

        class W:
            def __init__(self): self.out = b""
            def write(self, b): self.out += b
            async def drain(self): pass
            def close(self): pass
            async def wait_closed(self): pass
            def get_extra_info(self, k): return ("203.0.113.9", 1234)
        w = W()
        await honeypot._handle(r, w, "redis", 6379, honeypot.REDIS_BANNER)
        return w.out

    out = asyncio.run(run())
    assert out.startswith(b"-NOAUTH") and seen == [("redis", 6379)]

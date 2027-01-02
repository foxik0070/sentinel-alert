"""Fake-banner honeypot. Captures SSH (2222) and HTTP (8080) connect attempts.

Each attempt is GeoIP-enriched, persisted to the `attacks` table, broadcast over
the shared asyncio Queue, and (optionally) forwarded via the Sentinel bridge.
"""
import asyncio
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta

import bridge
import decoy
import geoip
import maze
import texts
import webmaze
import conf as _conf

sqlite3.register_adapter(datetime, lambda val: val.isoformat())

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(_conf.DATA_DIR, "alerts.db")

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n"
HTTP_RESPONSE = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"Server: nginx/1.18.0\r\n"
    b"WWW-Authenticate: Basic realm=\"Admin\"\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n\r\n"
)

# Deception banners for further protocols — realistic fake services luring attackers
FTP_BANNER    = b"220 (vsFTPd 3.0.3)\r\n"
TELNET_BANNER = b"\xff\xfb\x01\xff\xfb\x03\r\nUbuntu 22.04.3 LTS\r\nlogin: "
SMTP_BANNER   = b"220 mail.local ESMTP Postfix (Ubuntu)\r\n"
VNC_BANNER    = b"RFB 003.008\n"
REDIS_BANNER  = b"-NOAUTH Authentication required.\r\n"


def _mysql_greeting() -> bytes:
    """A MySQL 8.0 server handshake (protocol 10) with a fixed, harmless salt: enough for a client to send its login."""
    body = (b"\x0a" + b"8.0.35-0ubuntu0.22.04.1\x00" + (1).to_bytes(4, "little") + b"abcdefgh\x00"
            + b"\xff\xff" + b"\xff" + b"\x02\x00" + b"\xff\xdf" + b"\x15" + b"\x00" * 10
            + b"ijklmnopqrst\x00" + b"mysql_native_password\x00")
    return len(body).to_bytes(3, "little") + b"\x00" + body


MYSQL_BANNER = _mysql_greeting()
# RDP/SMB are binary — connect capture only, without a banner

# Minecraft (Java edition): only the server list ping and the start of a login are answered, with fixed texts.
MC_VERSION, MC_PROTOCOL, MC_MOTD = "1.20.4", 765, "A Minecraft Server"
MC_KICK = "You are not white-listed on this server!"
MC_MAX_PACKET = 1024
MC_MAX_NEXT = 10             # packets after the refused login that are kept as a text

MAX_PAYLOAD = 512
MAX_SESSION = 4096          # session capture — accumulated payload of the whole session
READ_TIMEOUT = 8.0


def _value(text: str) -> str:
    """What the attacker sent as one value of the bracket part: no control characters and no entry separator, so that
    it cannot add entries of its own (the same as ssh_trap.creds_entry)."""
    return re.sub(r" (?:\| )+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", text))


def _extract_creds(text: str) -> str:
    """Extracts interesting traces from a session: HTTP Basic auth, User-Agent, login attempts."""
    import base64 as _b64
    import re as _re
    out = []
    m = _re.search(r"Authorization:\s*Basic\s+(\S+)", text, _re.I)
    if m:
        try:
            out.append("basic=" + _value(_b64.b64decode(m.group(1)).decode("utf-8", "replace"))[:60])
        except Exception:
            pass
    m = _re.search(r"User-Agent:\s*(.+)", text, _re.I)
    if m:
        out.append("ua=" + _value(m.group(1).strip())[:80])
    # The SSH client banner (SSH-2.0-...) identifies the tool
    m = _re.search(r"SSH-2\.0-\S+", text)
    if m:
        out.append("ssh=" + _value(m.group(0))[:60])
    return " | ".join(out)[:200]


# Marks a session in the bracket part of the payload. An address with such sessions only is blocked for a short time
# and stays out of the exported lists.
BROWSER_LIKE = "browser-like"


_STUN_COOKIE = b"\x21\x12\xa4\x42"


def _ice_tcp(data: bytes) -> bool:
    """WebRTC over TCP (ICE-TCP): a STUN binding request behind a 2-byte length that fits it (RFC 4571)."""
    return (data[2:4] == b"\x00\x01" and data[6:10] == _STUN_COOKIE
            and int.from_bytes(data[:2], "big") == 20 + int.from_bytes(data[4:6], "big"))


# Any method a script may use: a whole request line of HTTP/1, never CONNECT, TRACE or TRACK (browsers refuse them).
_OTHER_METHOD = re.compile(rb"(?!(?:CONNECT|TRACE|TRACK) )[!#$%&'*+.^_`|~0-9A-Za-z-]{1,40} /[^ \r\n]* HTTP/1\.[01]\r\n")


MAX_HOST = 300              # a DNS name has at most 253 characters


def _names_host(value: bytes) -> bool:
    """Is the value of a Host header a name (its last part has a letter), not an address? Without a regular expression:
    one over this value took seconds for 8 kB of letters and stopped every trap of the process."""
    if len(value) > MAX_HOST:
        return False
    name, colon, port = value.strip(b" \t").lower().partition(b":")
    if colon and not port.isdigit():
        return False
    head, dot, last = (name[:-1] if name.endswith(b".") else name).rpartition(b".")
    return (bool(dot) and not (head + last).translate(None, b"abcdefghijklmnopqrstuvwxyz0123456789.-")
            and any(97 <= c <= 122 for c in last))


def _rebound(head: bytes) -> bool:
    """A browser's request (Accept-Language and Accept-Encoding) to a host given by name, not by address."""
    names = {}
    for line in head.split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon and len(name) <= 15:
            names.setdefault(name.lower(), []).append(value)
    return b"accept-language" in names and b"accept-encoding" in names and any(map(_names_host, names.get(b"host", [])))


def _from_browser(data: bytes) -> bool:
    """Could a web page have made its visitor's browser send this? Then the address may be an innocent visitor's.

    A page reaches any port with an HTTP request (image, form), with TLS (https://address:port), with a bare
    connection (preconnect) or with STUN (WebRTC). What it cannot do is remove the browser's User-Agent. A page whose
    own name was made to point here (DNS rebinding) sends any method and in some browsers its own User-Agent; Host is
    then that name and the two Accept headers a page cannot remove are there. Sec-Fetch-* and Referer are no use: the
    first are not sent over plain HTTP and the second can be switched off by the page.
    """
    if not data or data[:2] == b"\x16\x03" or data[4:8] == _STUN_COOKIE or _ice_tcp(data):
        return True
    if not re.match(rb"(?:GET|HEAD|POST|OPTIONS) ", data) and not _OTHER_METHOD.match(data):
        return False
    head, complete, _body = data.partition(b"\r\n\r\n")
    # headers cut off (very long URL): the User-Agent may be in the part we did not get
    return (not complete or bool(re.search(rb"(?i)\r\nUser-Agent:[ \t]*(?:Mozilla|Opera)/", head))
            or _rebound(head))


def _marked(creds: str, data: bytes) -> str:
    if not _from_browser(data):
        return creds
    return BROWSER_LIKE + (" | " + creds if creds else "")


def _mysql_user(raw: bytes) -> str:
    """User name from a MySQL client login packet (4+4 bytes capabilities/max packet, charset, 23 zero bytes, name).
    Works on the raw bytes: the capability bytes are not valid UTF-8."""
    import re as _re
    m = _re.search(rb"^.{3}\x01.{8}.\x00{23}([\x20-\x7e]{1,32})\x00", raw, _re.S)
    return m.group(1).decode("ascii") if m else ""


# ── JA3 TLS fingerprint ────────────────────────────────────────────────────────
def _ja3_from_client_hello(data: bytes):
    """Computes the JA3 fingerprint from a TLS ClientHello. Returns (ja3_str, md5) or None."""
    import hashlib as _h
    import struct as _st
    try:
        if len(data) < 44 or data[0] != 0x16:      # TLS handshake record
            return None
        # skip record header (5) + handshake type (1) + length (3)
        p = 5
        if data[p] != 0x01:                          # ClientHello
            return None
        p += 4
        ver = _st.unpack(">H", data[p:p + 2])[0]     # legacy_version
        p += 2 + 32                                  # version + random
        sid_len = data[p]; p += 1 + sid_len          # session id
        cs_len = _st.unpack(">H", data[p:p + 2])[0]; p += 2
        ciphers = [_st.unpack(">H", data[p + i:p + i + 2])[0] for i in range(0, cs_len, 2)]
        p += cs_len
        comp_len = data[p]; p += 1 + comp_len         # compression methods
        exts, curves, ecpf = [], [], []
        if p + 2 <= len(data):
            ext_total = _st.unpack(">H", data[p:p + 2])[0]; p += 2
            end = p + ext_total
            while p + 4 <= end and p + 4 <= len(data):
                etype = _st.unpack(">H", data[p:p + 2])[0]
                elen = _st.unpack(">H", data[p + 2:p + 4])[0]
                exts.append(etype)
                body = data[p + 4:p + 4 + elen]
                if etype == 0x000a and len(body) >= 2:   # supported_groups
                    n = _st.unpack(">H", body[:2])[0]
                    curves = [_st.unpack(">H", body[2 + i:4 + i])[0] for i in range(0, n, 2)]
                elif etype == 0x000b and len(body) >= 1:  # ec_point_formats
                    ecpf = list(body[1:1 + body[0]])
                p += 4 + elen
        _GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
                   0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
        f = lambda lst: "-".join(str(x) for x in lst if x not in _GREASE)
        ja3 = f"{ver},{f(ciphers)},{f(exts)},{f(curves)},{f(ecpf)}"
        return ja3, _h.md5(ja3.encode()).hexdigest()
    except Exception:
        return None


def _varint(buf: bytes, p: int):
    """(value, next position) of a Minecraft VarInt; IndexError = not all there yet, ValueError = not a VarInt."""
    value = 0
    for i in range(5):
        byte = buf[p + i]
        value |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            return value, p + i + 1
    raise ValueError("VarInt too long")


def _mc_varint(n: int) -> bytes:
    out = b""
    while True:
        n, byte = n >> 7, n & 0x7F
        out += bytes([byte | (0x80 if n else 0)])
        if not n:
            return out


def _mc_packet(pid: int, body: bytes) -> bytes:
    data = _mc_varint(pid) + body
    return _mc_varint(len(data)) + data


def _mc_string(text: str) -> bytes:
    raw = text.encode()
    return _mc_varint(len(raw)) + raw


def _mc_read_string(body: bytes, p: int, limit: int):
    n, p = _varint(body, p)
    if n > limit or p + n > len(body):
        raise ValueError("bad string")
    # what is kept goes into the bracket part of the payload: printable only, no entry separator
    text = body[p:p + n].decode("utf-8", "replace")
    return "".join(c for c in text if c.isprintable() and c not in "|[]")[:64], p + n


def _mc_after(raw: bytes, p: int) -> list:
    """Traces of what came after the login: the number of a packet and the text in it. Compressed or encrypted
    packets are not opened, they have hardly any text."""
    out = []
    try:
        while p < len(raw) and len(out) < MC_MAX_NEXT:
            length, start = _varint(raw, p)
            p = start + length
            if length <= 0 or p > len(raw):
                break
            pid, at = _varint(raw, start)
            text = " ".join(t.decode() for t in re.findall(rb"[\x20-\x7e]{3,}", raw[at:p]))
            out.append(("mc_next=0x%02x %s" % (pid, "".join(c for c in text if c not in "|[]")[:100])).strip())
    except (IndexError, ValueError):
        pass
    return out


async def _minecraft(reader, writer):
    """Talk the few packets of a ping or a login. Returns (raw bytes received, list of traces).

    A login is refused at once; what the client sends after it is only read, within the limits of any session.
    """
    raw, pos, traces, state = b"", 0, [], 0
    deadline = asyncio.get_event_loop().time() + READ_TIMEOUT

    async def more():
        nonlocal raw
        remaining = deadline - asyncio.get_event_loop().time()
        if remaining <= 0 or len(raw) >= MAX_SESSION:
            return False
        chunk = await asyncio.wait_for(reader.read(MAX_SESSION - len(raw)), min(remaining, 2.0))
        raw += chunk
        return bool(chunk)

    try:
        for _ in range(4):                      # handshake, request, ping is the longest exchange
            while pos >= len(raw):
                if not await more():
                    return raw, traces
            if state == 0 and raw[0] == 0xFE:   # the ping of clients older than 1.7
                traces.append("mc=legacy-ping")
                text = "\u00a71\x00127\x00%s\x00%s\x000\x0020" % (MC_VERSION, MC_MOTD)
                writer.write(b"\xff" + len(text).to_bytes(2, "big") + text.encode("utf-16-be"))
                await writer.drain()
                return raw, traces
            while True:
                try:
                    length, start = _varint(raw, pos)
                    if not 0 < length <= MC_MAX_PACKET:
                        return raw, traces
                    if start + length <= len(raw):
                        break
                except IndexError:
                    pass
                if not await more():
                    return raw, traces
            body, pos = raw[start:start + length], start + length
            pid, p = _varint(body, 0)
            if state == 0 and pid == 0:
                proto, p = _varint(body, p)
                host, p = _mc_read_string(body, p, 255 * 4)
                next_state, _p = _varint(body, p + 2)
                state = 1 if next_state == 1 else 2
                traces += ["mc=%s" % ("status" if state == 1 else "login"), "mc_proto=%d" % proto, "mc_host=%s" % host]
            elif state == 1 and pid == 0:
                status = {"version": {"name": MC_VERSION, "protocol": MC_PROTOCOL},
                          "players": {"max": 20, "online": 0}, "description": {"text": MC_MOTD}}
                writer.write(_mc_packet(0, _mc_string(json.dumps(status))))
                await writer.drain()
            elif state == 1 and pid == 1 and len(body) - p == 8:
                writer.write(_mc_packet(1, body[p:]))
                await writer.drain()
                break
            elif state == 2 and pid == 0:
                name, _p = _mc_read_string(body, p, 64)
                traces.append("mc_user=%s" % name)
                writer.write(_mc_packet(0, _mc_string(json.dumps({"text": MC_KICK}))))
                await writer.drain()
                try:
                    while await more():
                        pass
                except (asyncio.TimeoutError, ConnectionError, OSError):
                    pass
                return raw, traces + _mc_after(raw, pos)
            else:
                break
    except (asyncio.TimeoutError, ConnectionError, OSError, IndexError, ValueError):
        pass
    return raw, traces


def _persist(event, moves=""):
    """The id of the new row."""
    # Runs in a worker thread: waiting for a busy database is better than losing the record of an attack.
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        conn.execute("PRAGMA synchronous=NORMAL")     # WAL: no fsync per record while others wait for the lock
        # payload = session capture; creds/JA3 are prepended for visibility in IP intel
        pl = event.get("payload", "")
        # a text of the attacker that begins like the bracket part gets an empty one in front of it
        if event.get("creds") or pl.startswith("["):
            pl = _stored(event.get("creds") or "", pl)
        row = conn.execute(
            "INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country, lat, lon, isp) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                event["ts"],
                event["src_ip"],
                event["dst_port"],
                event["protocol"],
                pl,
                event["country"],
                event["lat"],
                event["lon"],
                event["isp"],
            ),
        )
        if moves:           # of the decoy game: one row for the whole session
            conn.execute("INSERT INTO maze_moves (ts, src_ip, moves) VALUES (?,?,?)", (event["ts"], event["src_ip"], moves))
        conn.commit()
        return row.lastrowid
    finally:
        conn.close()


def _stored(creds: str, text: str) -> str:
    """The payload column of a session: what was read from it in brackets, then the session."""
    # "] " ends this part for its readers (ioc.py): inside it the space is a no-break one, and a long
    # session is cut before the end mark, not with it
    creds = creds.replace("] ", "]\u00a0")[:MAX_SESSION - 3]
    return f"[{creds}] {text}"[:MAX_SESSION]


# Limits on simultaneous sessions. The honeypot, the web interface and the ssh calls that block
# attackers share one process and one file-descriptor limit, so a flood of slow connections used to end in
# "Too many open files": the web interface refused connections and blocking stopped working exactly while
# under attack. Connections over a limit are closed at once (the first ones from an address are still recorded).
MAX_CONCURRENT = 200        # sessions at the same time, all addresses together
MAX_PER_IP = 10             # sessions at the same time from one address
_active = 0
_per_ip: dict = {}
_dropped = 0
_dropped_logged_at = 0.0


def _admit(src_ip: str) -> bool:
    """Reserve a slot for a new session; False when a limit is reached."""
    global _active, _dropped
    if _active >= MAX_CONCURRENT or _per_ip.get(src_ip, 0) >= MAX_PER_IP:
        _dropped += 1
        return False
    _active += 1
    _per_ip[src_ip] = _per_ip.get(src_ip, 0) + 1
    return True


def _release(src_ip: str) -> None:
    global _active
    _active = max(0, _active - 1)
    n = _per_ip.get(src_ip, 0) - 1
    if n > 0:
        _per_ip[src_ip] = n
    else:
        _per_ip.pop(src_ip, None)


def _report_dropped() -> None:
    """At most once a minute, so a flood does not flood the log as well."""
    global _dropped, _dropped_logged_at
    import time
    now = time.monotonic()
    if _dropped and now - _dropped_logged_at >= 60:
        print(f"honeypot: {_dropped} connection(s) over the limit were closed ({MAX_CONCURRENT} total, {MAX_PER_IP} per address)")
        _dropped = 0
        _dropped_logged_at = now


def _is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


async def _handle(reader, writer, protocol, port, banner):
    peer = writer.get_extra_info("peername")
    src_ip = peer[0] if peer else "0.0.0.0"
    if not _admit(src_ip):
        _report_dropped()
        try:
            writer.close()
        except Exception:
            pass
        return
    try:
        await _session(reader, writer, protocol, port, banner, src_ip)
    finally:
        try:
            writer.close()          # also when the session failed: the socket must not outlive its slot
        except Exception:
            pass
        _release(src_ip)


async def _session(reader, writer, protocol, port, banner, src_ip):
    if protocol == "http" and (_conf.HONEYPOT_MAZE or _conf.HONEYPOT_WEB_MAZE):
        # The decoy game comes first: the decoy file of an agent is read by somebody INSIDE the network, so private
        # addresses must be answered here (they are still not recorded as attacks, blocked or published).
        first = await _read_first(reader)
        if _conf.HONEYPOT_MAZE and await _recover(writer, src_ip, first):
            return
        if _conf.HONEYPOT_WEB_MAZE and not _is_private(src_ip) and await _web_maze(writer, src_ip, first):
            return
        reader = _Prefixed(first, reader)
    try:
        addr = ipaddress.ip_address(src_ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
    except ValueError:
        pass
    # Session capture — read several rounds until the timeout, accumulate the whole session
    payload, traces = b"", []
    try:
        if protocol == "minecraft":
            payload, traces = await _minecraft(reader, writer)
        elif banner:
            writer.write(banner)
            await writer.drain()
        deadline = asyncio.get_event_loop().time() + READ_TIMEOUT
        while protocol != "minecraft" and len(payload) < MAX_SESSION:
            remaining = deadline - asyncio.get_event_loop().time()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(4096), min(remaining, 2.0))
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            payload += chunk
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    text = payload.decode("utf-8", errors="replace")
    creds = _extract_creds(text)
    # JA3 fingerprint if the attacker sent a TLS ClientHello
    mu = _mysql_user(payload) if protocol == "mysql" else ""
    if mu:
        creds = (creds + " | " if creds else "") + f"mysql_user={_value(mu)}"
    if traces:
        creds = " | ".join([creds] * bool(creds) + traces)[:MAX_SESSION // 2]
    ja3 = _ja3_from_client_hello(payload)
    if ja3:
        creds = (creds + " | " if creds else "") + f"ja3={ja3[1]}"
    await _record(protocol, port, src_ip, text, _marked(creds, payload), ja3[1] if ja3 else "")


async def _read_first(reader) -> bytes:
    """The first request, which may come in parts: up to the end of its headers and of the body it announces."""
    data = b""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 2.0
    try:
        while len(data) < MAX_SESSION:
            chunk = await asyncio.wait_for(reader.read(MAX_SESSION - len(data)), deadline - loop.time())
            if not chunk:
                break
            data += chunk
            if _complete(data):
                break
    except Exception:
        pass
    return data


def _complete(data: bytes) -> bool:
    if not data[:1].isupper():
        return True             # not HTTP (TLS, binary): nothing to wait for
    head, end, body = data.partition(b"\r\n\r\n")
    if not end:
        return False
    length = re.search(rb"(?i)\r\nContent-Length:[ \t]*(\d{1,7})", head)
    return not length or len(body) >= int(length.group(1))


class _Prefixed:
    """Gives back what was already read and then continues with the stream."""

    def __init__(self, first, reader):
        self._first, self._reader = first, reader

    async def read(self, n):
        if self._first:
            out, self._first = self._first, b""
            return out
        return await self._reader.read(n)


async def _recover(writer, src_ip, first: bytes) -> bool:
    """Answers GET/POST /recover (the decoy game as an HTTP API). False = not a request for it."""
    m = re.match(rb"(?:GET|POST) /recover(?:/([a-z]{0,8}))?(?:\?([^ ]{0,300}))? HTTP/", first)
    if not m:
        return False
    token = ""
    for part in (m.group(2) or b"").decode("ascii", "replace").split("&"):
        if part.startswith("token="):
            token = part[6:]
    if not token:
        h = re.search(rb"(?i)\r\nAuthorization: *Bearer +([A-Za-z0-9_-]{1,120})", first)
        token = h.group(1).decode() if h else ""
    # In its own service the honeypot has no decoy secret: the web service checks the token, the game goes by address.
    host = "" if _forward else decoy.host_of(token)
    player = token if host else src_ip          # an invented token must not give a new player (and evict the others)
    body = maze.play(player, (m.group(1) or b"").decode()) + "\n"
    if _forward:
        _forward({"kind": "maze", "src_ip": src_ip, "token": token})
    elif host:
        decoy.token_used(host, src_ip)
    elif not _is_private(src_ip):
        decoy.played(src_ip)
    try:
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body.encode())
                     + body.encode())
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    if not _is_private(src_ip):
        line = first.split(b"\r\n", 1)[0].decode("utf-8", "replace")[:200]
        await _record("http", _conf.HONEYPOT_HTTP_PORT, src_ip, line,
                      _marked("maze=%d/%d" % (maze.progress(player) or (1, 0)), first))
    return True


async def _web_maze(writer, src_ip, first: bytes) -> bool:
    """Answers a request for the decoy company (webmaze.py). False = not a request for it."""
    creds = _extract_creds(first.decode("utf-8", errors="replace"))
    answer = webmaze.respond(src_ip, first, _from_browser(first), creds)
    if not answer:
        return False
    try:
        writer.write(answer[0])
        await writer.drain()
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    for report in answer[1]:
        await _report_maze(report)
    return True


async def _report_maze(report: dict) -> None:
    """How far a source got: published here, or handed to the web service."""
    report = {**report, "ts": datetime.now().isoformat()}
    if _forward:
        _forward({"kind": "webmaze", "src_ip": report.pop("ip"), **report})
    else:
        await publish_maze(**report)


async def _flush_maze() -> None:
    while True:
        await asyncio.sleep(10)
        try:
            for report in webmaze.flush():
                await _report_maze(report)
        except Exception as e:
            print(f"web maze: {e!r}", flush=True)


def _maze_row(ts, ip, depth, requests, services, linked):
    """Adds a report to the one record of the source. (the record as it was, as it is now); None, ... = a new visit."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        old = conn.execute("SELECT ts, first, depth, requests, counter, services, linked, attack_id FROM webmaze WHERE ip=?",
                           (ip,)).fetchone()
        if old and datetime.fromisoformat(ts) - datetime.fromisoformat(old[0]) > timedelta(seconds=webmaze.SESSION_TTL):
            old = None
        if old:
            old = dict(zip(("ts", "first", "depth", "requests", "counter", "services", "linked", "attack_id"), old))
        # the honeypot counts from zero again after its restart or when it forgot the source
        delta = requests - old["counter"] if old and requests >= old["counter"] else requests
        new = {"first": old["first"] if old else ts, "depth": max(depth, old["depth"] if old else 0),
               "requests": delta + (old["requests"] if old else 0), "delta": delta,
               "services": " ".join(s for s in webmaze.SERVICES if s in services or old and s in old["services"].split()),
               "linked": " ".join(dict.fromkeys((old["linked"].split() if old else []) + linked))[:250],
               "attack_id": old["attack_id"] if old else None}
        conn.execute("INSERT OR REPLACE INTO webmaze (ip, ts, first, depth, requests, counter, services, linked, attack_id) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", (ip, ts, new["first"], new["depth"], new["requests"], requests,
                                                    new["services"], new["linked"], new["attack_id"]))
        for other in set(linked):              # the other side learns of the link too
            row = conn.execute("SELECT linked FROM webmaze WHERE ip=?", (other,)).fetchone()
            if row and ip not in row[0].split():
                conn.execute("UPDATE webmaze SET linked=? WHERE ip=?", (f"{row[0]} {ip}".strip()[:250], other))
        conn.commit()
        return old, new
    finally:
        conn.close()


def _maze_attack(ip, attack_id, payload=None) -> None:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        if payload is None:
            conn.execute("UPDATE webmaze SET attack_id=? WHERE ip=?", (attack_id, ip))
        else:
            conn.execute("UPDATE attacks SET payload=? WHERE id=? AND src_ip=?", (payload, attack_id, ip))
        conn.commit()
    finally:
        conn.close()


_maze_lock = None


async def publish_maze(ts, ip, depth, requests, services, linked, line, creds, browser, no_block=False):
    """One record and one attack per source and visit; further requests only update them (and count for blocking)."""
    global _maze_lock
    flags = {"no_block": True} if no_block else {}
    _maze_lock = _maze_lock or asyncio.Lock()
    loop = asyncio.get_running_loop()
    async with _maze_lock:
        try:
            old, new = await loop.run_in_executor(None, _maze_row, ts, ip, depth, requests, services, linked)
            summary = "web_maze=depth %d, %d requests, %s" % (new["depth"], new["requests"], new["services"])
            if new["linked"]:
                summary += ", linked " + new["linked"]
            creds = " | ".join([BROWSER_LIKE] * browser + [creds] * bool(creds) + [summary])
            if not old:
                attack_id = await _publish(ts, "http", _conf.HONEYPOT_HTTP_PORT, ip, line, creds, extra={"web_maze": True, **flags})
                await loop.run_in_executor(None, _maze_attack, ip, attack_id)
            else:
                await loop.run_in_executor(None, _maze_attack, ip, old["attack_id"], _stored(creds, line))
        except sqlite3.Error as e:
            print(f"web maze: not stored: {e}", flush=True)
            return
    queue = _broadcast_queue
    if queue is None:
        return
    events = []
    if old and new["delta"] > 0:        # for automatic blocking only (runtime.py), nobody is shown this
        events.append({"type": "maze_hit", "source": "honeypot", "src_ip": ip, "hits": new["delta"],
                       "web_maze": True, "browser_like": browser, "ts": ts, "protocol": "http", **flags})
    # a line in the live log when the source reaches a kind of service it has not seen, or gets linked
    if (new["services"] != (old["services"] if old else "") and new["depth"]) or new["linked"] != (old["linked"] if old else ""):
        events.append({"type": "log", "level": "attack", "source": "honeypot", "ts": ts,
                       **texts.log_event("webmaze_log", ip=ip, depth=new["depth"], requests=new["requests"],
                                         services=new["services"] + (" \u2194 " + new["linked"] if new["linked"] else ""))})
    for event in events:
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass


async def _record(protocol, port, src_ip, text, creds, ja3="", moves=""):
    """One finished session (shared by the banner and the SSH trap): published here, or handed to the web service."""
    if _forward:
        _forward({"kind": "attack", "ts": datetime.now().isoformat(), "protocol": protocol, "src_ip": src_ip,
                  "payload": text[:MAX_SESSION], "creds": creds[:MAX_SESSION], "ja3": ja3, **({"moves": moves} if moves else {})})
        return
    await _publish(datetime.now().isoformat(), protocol, port, src_ip, text, creds, ja3, moves)


async def _publish(ts, protocol, port, src_ip, text, creds, ja3="", moves="", extra=None):
    """Enrich, persist, broadcast and forward. The id of the stored row, None when it was not stored."""
    lat, lon, country, isp = geoip.lookup(src_ip)
    event = {
        "ts": ts,
        "src_ip": src_ip,
        "dst_port": port,
        "protocol": protocol,
        "payload": text[:MAX_SESSION],
        "creds": creds,                  # credentials / user-agent / JA3
        "ja3": ja3,
        "browser_like": creds.split(" | ")[0] == BROWSER_LIKE,
        "country": country,
        "lat": lat,
        "lon": lon,
        "isp": isp,
        **(extra or {}),
    }

    row = None
    try:
        row = await asyncio.get_running_loop().run_in_executor(None, _persist, event, moves)
    except Exception as e:
        print(f"honeypot persist failed: {e}")

    queue = _broadcast_queue
    if queue is not None:
        for ev in (
            {"type": "attack", "source": "honeypot", **event},
            {"type": "log", "level": "attack", "source": "honeypot",
             "msg": f"{protocol.upper()} hit :{port} from {src_ip} ({country})",
             "ts": event["ts"]},
        ):
            try:
                queue.put_nowait(ev)
            except asyncio.QueueFull:
                pass

    asyncio.create_task(bridge.forward({"type": "attack", **event}))
    return row


_broadcast_queue: asyncio.Queue | None = None
_tasks = []     # kept: a task nobody refers to may be collected
_forward = None     # set in the honeypot's own service (honeypot_service.py): takes a message for the web service


# Extra deception services: proto → (default port, banner). Enabled in the config.
EXTRA_SERVICES = {
    "ftp":    (21,   FTP_BANNER),
    "telnet": (23,   TELNET_BANNER),
    "smtp":   (25,   SMTP_BANNER),
    "rdp":    (3389, None),
    "smb":    (445,  None),
    "vnc":    (5900, VNC_BANNER),
    "mysql":  (3306, MYSQL_BANNER),
    "redis":  (6379, REDIS_BANNER),
    "minecraft": (25565, None),
}


async def start(queue: asyncio.Queue, ssh_port=2222, http_port=8080, host="0.0.0.0",
                extra=None, ssh_capture=False):
    """Start listeners. `extra` = list of protocol names from EXTRA_SERVICES."""
    global _broadcast_queue
    _broadcast_queue = queue

    async def ssh_cb(r, w):
        await _handle(r, w, "ssh", ssh_port, SSH_BANNER)

    async def http_cb(r, w):
        await _handle(r, w, "http", http_port, HTTP_RESPONSE)

    maze.configure(_conf.HONEYPOT_LURE and _conf.HONEYPOT_MAZE)
    ssh_server, mode = None, ""
    if ssh_capture:
        try:
            import ssh_trap
            ssh_trap.configure(_conf.HONEYPOT_NOTICE, _conf.HONEYPOT_NOTICE_SHARE)
            ssh_trap.configure_maze(_conf.HONEYPOT_MAZE_SHARE if _conf.HONEYPOT_MAZE else 0, _conf.HONEYPOT_LURE)
            ssh_trap.configure_gpu(_conf.HONEYPOT_FAKE_GPU)

            def _done(ip, user, password, commands, client, notice="", moves=""):
                if _is_private(ip):
                    return
                game = ssh_trap.maze_entry(ip)
                if game.startswith("yes:"):
                    if _forward:
                        _forward({"kind": "maze", "src_ip": ip, "token": ""})
                    else:
                        decoy.played(ip)
                creds = ssh_trap.creds_entry(user, password, commands, client, notice, game if user or commands else "")
                if not client:          # no SSH client: a bare connection or HTTP, which a web page can cause
                    creds = BROWSER_LIKE
                asyncio.get_running_loop().create_task(_record("ssh", ssh_port, ip, "", creds, "", moves))

            ssh_server = await ssh_trap.listen(host, ssh_port, os.path.join(_conf.DATA_DIR, "ssh_host_key"), _done)
            mode = " (command capture)"
        except ImportError:
            print("honeypot: ssh_capture is on but asyncssh is not installed, the SSH port keeps the banner mode")
        except Exception as e:
            print(f"honeypot: SSH trap failed to start ({e}), the SSH port keeps the banner mode")
    servers = [
        ssh_server or await asyncio.start_server(ssh_cb, host, ssh_port),
        await asyncio.start_server(http_cb, host, http_port),
    ]
    started = ["SSH=%d%s" % (ssh_port, mode), "HTTP=%d" % http_port]

    for name in (extra or []):
        svc = EXTRA_SERVICES.get(name)
        if not svc:
            continue
        port, banner = svc

        def _mk(proto, p, b):
            async def _cb(r, w):
                await _handle(r, w, proto, p, b)
            return _cb
        try:
            servers.append(await asyncio.start_server(_mk(name, port, banner), host, port))
            started.append(f"{name.upper()}={port}")
        except Exception as e:
            print(f"honeypot: {name}:{port} bind failed: {e}")

    if _conf.HONEYPOT_WEB_MAZE:
        _conf.keep_auth_secret()        # in its own service: a secret of its own, kept in its data directory
        webmaze.configure(_conf.AUTH_SECRET)
        _tasks.append(asyncio.create_task(_flush_maze()))
        started.append("web maze")
    print("Honeypot listening: " + " ".join(started))
    return servers

"""Fake-banner honeypot. Captures SSH (2222) and HTTP (8080) connect attempts.

Each attempt is GeoIP-enriched, persisted to the `attacks` table, broadcast over
the shared asyncio Queue, and (optionally) forwarded via the Sentinel bridge.
"""
import asyncio
import ipaddress
import os
import sqlite3
from datetime import datetime

import bridge
import geoip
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

MAX_PAYLOAD = 512
MAX_SESSION = 4096          # session capture — accumulated payload of the whole session
READ_TIMEOUT = 8.0


def _extract_creds(text: str) -> str:
    """Extracts interesting traces from a session: HTTP Basic auth, User-Agent, login attempts."""
    import base64 as _b64
    import re as _re
    out = []
    m = _re.search(r"Authorization:\s*Basic\s+(\S+)", text, _re.I)
    if m:
        try:
            out.append("basic=" + _b64.b64decode(m.group(1)).decode("utf-8", "replace")[:60])
        except Exception:
            pass
    m = _re.search(r"User-Agent:\s*(.+)", text, _re.I)
    if m:
        out.append("ua=" + m.group(1).strip()[:80])
    # The SSH client banner (SSH-2.0-...) identifies the tool
    m = _re.search(r"SSH-2\.0-\S+", text)
    if m:
        out.append("ssh=" + m.group(0)[:60])
    return " | ".join(out)[:200]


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


def _persist(event):
    conn = sqlite3.connect(DB_PATH)
    try:
        # payload = session capture; creds/JA3 are prepended for visibility in IP intel
        pl = event.get("payload", "")
        if event.get("creds"):
            pl = f"[{event['creds']}] {pl}"[:MAX_SESSION]
        conn.execute(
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
        conn.commit()
    finally:
        conn.close()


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
        _release(src_ip)


async def _session(reader, writer, protocol, port, banner, src_ip):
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
    payload = b""
    try:
        if banner:
            writer.write(banner)
            await writer.drain()
        deadline = asyncio.get_event_loop().time() + READ_TIMEOUT
        while len(payload) < MAX_SESSION:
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
        creds = (creds + " | " if creds else "") + f"mysql_user={mu}"
    ja3 = _ja3_from_client_hello(payload)
    if ja3:
        creds = (creds + " | " if creds else "") + f"ja3={ja3[1]}"
    await _record(protocol, port, src_ip, text, creds, ja3[1] if ja3 else "")


async def _record(protocol, port, src_ip, text, creds, ja3=""):
    """Enrich, persist, broadcast and forward one finished session (shared by the banner and the SSH trap)."""
    lat, lon, country, isp = geoip.lookup(src_ip)
    event = {
        "ts": datetime.now().isoformat(),
        "src_ip": src_ip,
        "dst_port": port,
        "protocol": protocol,
        "payload": text[:MAX_SESSION],
        "creds": creds,                  # credentials / user-agent / JA3
        "ja3": ja3,
        "country": country,
        "lat": lat,
        "lon": lon,
        "isp": isp,
    }

    try:
        await asyncio.get_running_loop().run_in_executor(None, _persist, event)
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


_broadcast_queue: asyncio.Queue | None = None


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

    ssh_server, mode = None, ""
    if ssh_capture:
        try:
            import ssh_trap
            ssh_trap.configure(_conf.HONEYPOT_NOTICE, _conf.HONEYPOT_NOTICE_SHARE)

            def _done(ip, user, password, commands, client, notice=""):
                if _is_private(ip):
                    return
                asyncio.get_running_loop().create_task(_record(
                    "ssh", ssh_port, ip, "", ssh_trap.creds_entry(user, password, commands, client, notice)))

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

    print("Honeypot listening: " + " ".join(started))
    return servers

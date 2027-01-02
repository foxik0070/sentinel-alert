"""The web service's side of the honeypot: either start the listeners here, or take events from the honeypot's service.

Everything that arrives on the socket comes from the process that faces the internet and is treated as untrusted. It can
only say "this address connected to this service and sent this text" (or "played the decoy game"): the port comes from
the configuration here, the country and ISP are looked up here, the address must be a public one, sizes and rates are
limited. Nothing in a message is a command, a file name or a host to contact.
"""
import asyncio
import ipaddress
import json
import os
import re
import time
from collections import Counter
from datetime import datetime, timedelta

import conf
import decoy
import honeypot
import netbind

MAX_LINE = 65536
MAX_EVENTS_PER_MIN = 1200       # all events together
MAX_PER_ADDRESS = 120           # events of one address in a minute, the others are only counted
RESERVED = 2                    # of every address in a minute, also when the common limit is used up (at most twice that limit)
MAX_ADDRESSES_PER_HOUR = 2000   # different source addresses: each of them can end up blocked on the router
MAX_UNBLOCKED_PER_MIN = 300     # events of the addresses over that (or over their network's share): stored, never blocked
MAX_PER_NETWORK = 32            # of them out of one IPv6 /64, so one network cannot use them all up
MAX_CONNECTIONS = 2
MOVES = re.compile(r"(?:\d{1,4}[nsew][1-9]!?(?: (?!\Z)|\Z)){1,500}")       # FakeShell.moves_entry() in ssh_trap.py


# uvloop (under uvicorn) closes a server nobody refers to: every server started here is kept for the process's life.
_servers = []
_events = None      # (server, inode of its socket file)


async def start_listeners(queue):
    """The honeypot's own listeners in this process (running from git, or the split is switched off)."""
    hosts, bad = netbind.resolve_all(conf.HONEYPOT_HOST)
    for entry, why in bad:
        print(f"honeypot: ignoring listen address {entry!r}: {why}")
    started = await honeypot.start(queue, host=hosts or [netbind.LOOPBACK], ssh_port=conf.HONEYPOT_SSH_PORT,
                                http_port=conf.HONEYPOT_HTTP_PORT, extra=conf.HONEYPOT_EXTRA,
                                ssh_capture=conf.HONEYPOT_SSH_CAPTURE)
    _servers.extend(started)
    return started


async def start(queue):
    """At the web service's start: take events from the honeypot's service, or listen here; nothing when switched off."""
    if not conf.HONEYPOT_ENABLED:
        print("honeypot: switched off by [honeypot] enabled")
    elif conf.HONEYPOT_SOCKET:      # the listeners run as their own service, here only its events arrive
        await serve(queue, conf.HONEYPOT_SOCKET)
    else:
        await start_listeners(queue)


def _ports() -> dict:
    ports = {"ssh": conf.HONEYPOT_SSH_PORT, "http": conf.HONEYPOT_HTTP_PORT}
    ports.update({n: honeypot.EXTRA_SERVICES[n][0] for n in conf.HONEYPOT_EXTRA if n in honeypot.EXTRA_SERVICES})
    return ports


class _Limits:
    def __init__(self):
        self.minute, self.count = 0.0, 0
        self.stored = {}                # address -> events of this minute; bounded by the limits of a minute
        self.hour, self.addresses = 0.0, set()
        self.networks = Counter()       # IPv6 /64 -> how many of `addresses`
        self.dropped = Counter()        # the same addresses, "" = all others
        self.unblocked = 0              # events of this minute stored for addresses over the hourly limits
        self.no_block = False           # of the event admitted last
        self.warned = False             # the hourly limit was announced in this hour

    def admit(self, ip: str) -> bool:
        now = time.monotonic()
        if now - self.minute >= 60:
            self._say_dropped()
            self.minute, self.count, self.unblocked, self.stored = now, 0, 0, {}
        if now - self.hour >= 3600:
            self.hour, self.addresses, self.networks, self.warned = now, set(), Counter(), False
        n = self.stored.get(ip, 0)
        new = ip not in self.addresses
        net = str(ipaddress.ip_network((ip, 64), strict=False)) if ":" in ip else ""
        full = new and len(self.addresses) >= MAX_ADDRESSES_PER_HOUR
        over = full or (new and bool(net) and self.networks[net] >= MAX_PER_NETWORK)
        if over:        # still recorded, within a budget of its own: a flood of addresses must not hide who comes after it
            refused = n >= RESERVED or self.unblocked >= MAX_UNBLOCKED_PER_MIN
        else:
            refused = n >= MAX_PER_ADDRESS or (self.count >= MAX_EVENTS_PER_MIN
                                               and (n >= RESERVED or self.count >= 2 * MAX_EVENTS_PER_MIN))
        if full and not self.warned:
            self.warned = True
            self._warn(f"over {MAX_ADDRESSES_PER_HOUR} source addresses in an hour: further new ones are recorded "
                       "(as far as the limit allows) but not blocked automatically")
        if refused:
            self.dropped[ip if n else ""] += 1
            return False
        self.stored[ip] = n + 1
        self.no_block = over
        if over:
            self.unblocked += 1
            return True
        self.count += 1
        self.addresses.add(ip)
        if new and net:
            self.networks[net] += 1
        return True

    def _say_dropped(self) -> None:
        """Once a minute at most: how many events were not stored, and whose they were."""
        if not self.dropped:
            return
        worst = ", ".join(f"{ip or 'others'} {n}" for ip, n in self.dropped.most_common(5))
        msg = f"{sum(self.dropped.values())} event(s) over the limit were not stored ({worst})"
        self.dropped.clear()
        self._warn(msg)

    def _warn(self, msg: str) -> None:
        print(f"honeypot: {msg}", flush=True)
        if honeypot._broadcast_queue is not None:
            try:
                honeypot._broadcast_queue.put_nowait({"type": "log", "level": "warn", "source": "honeypot", "msg": msg,
                                                      "ts": datetime.now().isoformat()})
            except asyncio.QueueFull:
                pass


def _text(value, limit) -> str:
    return value[:limit].encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else ""


def _time(value) -> str:
    """The honeypot's time of the session (it may have waited in its buffer), if it is believable; else now."""
    now = datetime.now()
    try:
        ts = datetime.fromisoformat(value)
        if ts.tzinfo is None and now - timedelta(hours=1) <= ts <= now + timedelta(minutes=1):
            return ts.isoformat()
    except (TypeError, ValueError):
        pass
    return now.isoformat()


def _maze_report(msg: dict):
    """The fields of a report of the web maze, checked; None when they are not."""
    depth, requests = msg.get("depth"), msg.get("requests")
    services, linked = msg.get("services"), msg.get("linked")
    if not (type(depth) is int and 0 <= depth <= honeypot.webmaze.MAX_DEPTH and type(requests) is int and 0 < requests < 10**9
            and isinstance(services, list) and isinstance(linked, list)):
        return None
    try:
        linked = [str(ipaddress.ip_address(a)) for a in linked[:honeypot.webmaze.MAX_LINKED] if isinstance(a, str) and "%" not in a]
    except ValueError:
        return None
    return {"depth": depth, "requests": requests, "services": [s for s in honeypot.webmaze.SERVICES if s in services],
            "linked": linked, "line": _text(msg.get("line"), 200), "creds": _text(msg.get("creds"), 200),
            "browser": msg.get("browser") is True}


def _flags(limits) -> dict:
    return {"no_block": True} if limits.no_block else {}


async def handle_message(line: bytes, limits) -> bool:
    """One message of the honeypot. False = refused."""
    try:
        msg = json.loads(line)
        kind, ip = msg["kind"], msg["src_ip"]
        if not isinstance(ip, str) or "%" in ip:
            return False
        addr = ipaddress.ip_address(ip)
    except (ValueError, KeyError, TypeError, RecursionError):
        return False
    ip = str(addr)
    public = not (honeypot._is_private(ip) or addr.is_multicast or addr.is_unspecified or addr.is_reserved)
    if kind == "maze":          # also from inside: the decoy file of an agent is read by somebody in the network
        if not limits.admit(ip):
            return False
        host = decoy.host_of(_text(msg.get("token"), 120))
        if host:
            decoy.token_used(host, ip)
        elif public:
            decoy.played(ip)
        return True
    if kind == "webmaze":
        report = _maze_report(msg) if conf.HONEYPOT_WEB_MAZE and public else None
        if not report or not limits.admit(ip):
            return False
        await honeypot.publish_maze(_time(msg.get("ts")), ip, **report, **_flags(limits))
        return True
    protocol = msg.get("protocol")
    ports = _ports()
    if kind != "attack" or not isinstance(protocol, str) or protocol not in ports or not public or not limits.admit(ip):
        return False
    ja3, moves = _text(msg.get("ja3"), 32), _text(msg.get("moves"), 5000)
    flags = _flags(limits)
    await honeypot._publish(_time(msg.get("ts")), protocol, ports[protocol], ip,
                            _text(msg.get("payload"), honeypot.MAX_SESSION), _text(msg.get("creds"), honeypot.MAX_SESSION),
                            ja3 if re.fullmatch(r"[0-9a-f]{32}", ja3) else "",
                            *([moves] if protocol == "ssh" and MOVES.fullmatch(moves) else []),
                            **({"extra": flags} if flags else {}))
    return True


def listening(path: str) -> bool:
    """Is the event socket still served and still the file the honeypot connects to?"""
    try:
        return bool(_events) and _events[0].is_serving() and os.stat(path).st_ino == _events[1]
    except OSError:
        return False


async def serve(queue, path: str):
    """Listen for the honeypot's service. Access is limited by the directory of the socket (the package makes it
    readable for the web service and the honeypot only)."""
    global _events
    if _events:             # reopening: the old one is dead or its file is gone
        _events[0].close()
        _servers.remove(_events[0])
        _events = None
    honeypot._broadcast_queue = queue
    limits = _Limits()
    open_ = set()

    async def client(reader, writer):
        if len(open_) >= MAX_CONNECTIONS:
            open_.pop().close()         # a restarted honeypot replaces a connection left behind
        open_.add(writer)
        try:
            while True:
                line = await reader.readline()
                if not line.endswith(b"\n"):
                    break
                try:
                    await handle_message(line, limits)
                except Exception as e:
                    print(f"honeypot: event not stored: {e}", flush=True)
        except (ValueError, ConnectionError):       # a line over MAX_LINE: the connection ends
            pass
        finally:
            open_.discard(writer)
            writer.close()

    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    server = await asyncio.start_unix_server(client, path, limit=MAX_LINE)
    os.chmod(path, 0o666)
    _servers.append(server)
    _events = (server, os.stat(path).st_ino)
    print(f"Honeypot events: waiting on {path}")
    return server

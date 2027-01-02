"""Background pieces started from the lifespan: the heartbeat loop, the event
broadcaster and the configuration self-test."""

import alerts
import app_core
import asyncio
import bridge
import conf
import escalation
import georules
import mikrotik
import playbooks
import siem_export
import sqlite3
import texts
import threading
import threatintel
import time
from contextlib import closing
from datetime import datetime

from app_core import _PUBLIC_EVENTS, _audit, _auto_block_ignored, _auto_blocked, _auto_hits, _broadcast_queue, _clients, _clients_auth, _globe_event, _is_public_ip, _log_buffer, _notify_block, _solid

_geo = {"key": None, "rules": None}

HITS_WINDOW = 86400     # seconds: only the hits of one day add up to the auto_block threshold
MAX_HIT_ADDRESSES = 5000


def _count_hit(ip: str, threshold: int, n: int = 1) -> int:
    """Hits of the address within HITS_WINDOW, these `n` included (more than the threshold are not remembered)."""
    now = time.monotonic()
    hits = [t for t in _auto_hits.pop(ip, ()) if now - t < HITS_WINDOW] + [now] * max(1, min(n, threshold))
    _auto_hits[ip] = hits[-max(1, threshold):]
    if len(_auto_hits) > MAX_HIT_ADDRESSES:
        del _auto_hits[next(iter(_auto_hits))]          # the one not seen for the longest time
    return len(hits)


# Sources inside the web maze: ip -> when they were first seen there ([honeypot] web_maze_hold)
_maze_since: dict = {}
MAX_MAZE_SOURCES = 5000
_held: set = set()      # the blocks that wait, kept so their tasks are not collected


def _maze_delay(ev: dict) -> float:
    """Seconds the automatic block for this honeypot event has to wait."""
    hold = conf.HONEYPOT_WEB_MAZE_HOLD * 60
    ip = ev.get("src_ip") or ""
    if not hold or ev.get("source") != "honeypot" or not ip:
        return 0
    now = time.monotonic()
    since = _maze_since.get(ip)
    if ev.get("web_maze") and (since is None or now - since > HITS_WINDOW):
        _maze_since.pop(ip, None)
        since = _maze_since[ip] = now
        if len(_maze_since) > MAX_MAZE_SOURCES:
            del _maze_since[next(iter(_maze_since))]
    return 0 if since is None else max(0, since + hold - now)


def _held_db(sql: str, args: tuple = ()) -> list:
    try:
        with closing(sqlite3.connect(app_core.DB_PATH, timeout=5)) as conn, conn:
            return conn.execute(sql, args).fetchall()
    except sqlite3.Error as e:
        print(f"web maze: waiting blocks not saved or read: {e}", flush=True)
        return []


def _later(coro, delay: float, block: tuple = ()) -> None:
    """Runs the block now, or after `delay` seconds; a waiting `block` (ip, comment, timeout) is written down."""
    if delay and block:
        _held_db("INSERT OR REPLACE INTO held_blocks VALUES (?, ?, ?, ?)", (*block, time.time() + delay))

    async def wait():
        await asyncio.sleep(delay)
        await coro
        if block:
            _held_db("DELETE FROM held_blocks WHERE ip = ? AND comment = ?", block[:2])
    task = asyncio.create_task(wait() if delay else coro)
    _held.add(task)
    task.add_done_callback(_held.discard)


async def _block_held(ip: str, comment: str, timeout: str) -> None:
    ok, out = await asyncio.get_running_loop().run_in_executor(mikrotik.POOL, mikrotik.block_ip, ip, comment, timeout)
    if ok and not mikrotik.already_blocked(out):
        _audit("system", "mikrotik_autoblock", ip)
        await _notify_block(ip, comment, timeout or f"{conf.MIKROTIK_HONEYPOT_BLOCK_DAYS}d")
    elif not ok and not mikrotik.is_pending(ip):
        _auto_blocked.discard(ip)


def _restore_held() -> None:
    """The blocks that were waiting when the service stopped."""
    rows = _held_db("SELECT ip, comment, timeout, due FROM held_blocks")
    if not (conf.router_blocking() and conf.MIKROTIK_AUTO_BLOCK and conf.MODE_TYPE == "home"):
        return
    for ip, comment, timeout, due in rows:
        if _auto_block_ignored(ip):
            continue
        short, delay = comment.startswith(mikrotik.SHORT), max(0, due - time.time())
        if short:
            _auto_blocked.add(ip, ttl=conf.MIKROTIK_SHORT_BLOCK_SECONDS + delay, short=True)
        else:
            _auto_blocked.add(ip)
        _later(_block_held(ip, comment, timeout), delay, (ip, comment, timeout))


# ── Live clients ──────────────────────────────────────────────────────────────
# Every client has its own queue and sender: one that does not read must not hold back the others, nor the blocking.
OUTBOX_MAX = 500        # events waiting for one client; over it, or after SEND_TIMEOUT, the client is disconnected
SEND_TIMEOUT = 30
_outbox: dict = {}      # websocket -> (queue, task of its sender)


def _forget_client(ws) -> None:
    _clients.discard(ws)
    _clients_auth.discard(ws)
    _outbox.pop(ws, None)


async def _send_live(ws, queue):
    try:
        while ws in _clients:
            try:
                ev = await asyncio.wait_for(queue.get(), 60)
            except asyncio.TimeoutError:
                continue                    # look again whether the client is still here
            await asyncio.wait_for(ws.send_json(ev), SEND_TIMEOUT)
    except (Exception, asyncio.CancelledError):         # cancelled = its queue is full
        try:
            await asyncio.wait_for(ws.close(), 5)
        except Exception:
            pass
    finally:
        _forget_client(ws)


def _deliver(ws, ev: dict) -> None:
    if ws not in _outbox:
        queue = asyncio.Queue(maxsize=OUTBOX_MAX)
        _outbox[ws] = (queue, asyncio.create_task(_send_live(ws, queue)))
    queue, sender = _outbox[ws]
    try:
        queue.put_nowait(ev)
    except asyncio.QueueFull:
        _forget_client(ws)
        sender.cancel()


def _geo_reason(ip):
    """Why an address falls under the country/ASN rules of [mikrotik] (None = it does not)."""
    key = (conf.MIKROTIK_GEO_BLOCK_COUNTRIES, conf.MIKROTIK_GEO_BLOCK_ASNS,
           conf.MIKROTIK_GEO_ALLOW_COUNTRIES, conf.MIKROTIK_GEO_ALLOW_ASNS)
    if _geo["key"] != key:
        _geo["key"], _geo["rules"] = key, georules.Rules(*key)
    return _geo["rules"].match(ip)


async def _heartbeat_loop():
    """Send heartbeat to Sentinel every 60 seconds to keep agent ONLINE."""
    while True:
        await asyncio.sleep(60)
        await bridge.send_heartbeat()


def _short_block(ev: dict) -> bool:
    """A block for this event is short when the address has sent nothing but what a web page can make a browser send."""
    ip = ev.get("src_ip") or ev.get("ip") or ""
    if not ip or ev.get("type") not in ("attack", "ban", "maze_hit") or ev.get("source") in ("webhook", "demo"):
        return False
    if not ev.get("browser_like"):
        _solid[ip] = None
        if len(_solid) > 20000:
            del _solid[next(iter(_solid))]
    return ip not in _solid


def playbook_block(ip: str, comment: str, short: bool = False):
    """The `block` action of a playbook."""
    if not (conf.router_blocking() and conf.MODE_TYPE == "home" and _auto_blocked.may(ip, short)
            and _is_public_ip(ip) and not _auto_block_ignored(ip)):
        return
    timeout = "4w"
    if short:
        comment, timeout = mikrotik.shortened(comment, timeout)
        _auto_blocked.add(ip, ttl=conf.MIKROTIK_SHORT_BLOCK_SECONDS, short=True)
    else:
        _auto_blocked.add(ip)
    loop = app_core._loop

    def _do():
        ok, out = mikrotik.block_ip(ip, comment, timeout)
        if ok and mikrotik.already_blocked(out):
            return
        if ok:
            _audit("system", "playbook_block", ip)
            if loop and not loop.is_closed():          # live log and Sentinel, as for any other block
                asyncio.run_coroutine_threadsafe(_notify_block(ip, comment, timeout), loop)
        elif not mikrotik.is_pending(ip):       # a queued one is sent when the router answers again
            _auto_blocked.discard(ip)
    threading.Thread(target=_do, daemon=True).start()


async def _broadcaster():
    """Automatic blocking hangs on this task: an event that breaks it is said and skipped."""
    _restore_held()
    while True:
        try:
            await _broadcast_events()
        except Exception as e:
            print(f"broadcaster: event skipped: {e!r}", flush=True)


async def _broadcast_events():
    while True:
        ev = await _broadcast_queue.get()
        if ev.get("type") == "log":
            _log_buffer.append(ev)
        # MikroTik auto-block (HOME instance only): fail2ban ban → immediately,
        # honeypot/proxy attack → after reaching the hit threshold from one IP
        # Webhook events (authorized with the read-only token) are NEVER
        # blocked — otherwise the holder of a read token could get any address
        # blocked on the firewall. An address with nothing but sessions a web page
        # could have caused in a visitor's browser gets a short block (honeypot.py).
        short = _short_block(ev)
        if short:
            ev["short_block"] = True
        if (conf.MIKROTIK_AUTO_BLOCK and conf.router_blocking()
                and conf.MODE_TYPE == "home"
                and ev.get("type") in ("attack", "ban", "maze_hit")
                and ev.get("source") not in ("webhook", "demo") and not ev.get("no_block")):
            _bip = ev.get("src_ip") or ev.get("ip") or ""
            if (_bip and _auto_blocked.may(_bip, short) and _is_public_ip(_bip)
                    and not _auto_block_ignored(_bip)):
                _hits = _count_hit(_bip, conf.MIKROTIK_AUTO_BLOCK_THRESHOLD, ev.get("hits", 1))
                _delay = _maze_delay(ev)
                _geo_why = _geo_reason(_bip)
                threshold = 1 if (ev.get("type") == "ban" or _geo_why) else conf.MIKROTIK_AUTO_BLOCK_THRESHOLD
                if _hits >= threshold:
                    # A honeypot has no legitimate visitors: block for a year.
                    if ev.get("source") == "honeypot":
                        _comment, _tmo = "sentinel-honeypot", ""
                        _desc = f"{conf.MIKROTIK_HONEYPOT_BLOCK_DAYS}d"
                    elif _geo_why:
                        _comment, _tmo = "sentinel-geo", "4w"
                        _desc = f"4w ({_geo_why})"
                    else:
                        _comment, _tmo = "sentinel-auto", "1w"
                        _desc = _tmo

                    if short:
                        _comment, _tmo = mikrotik.shortened(_comment, _tmo)
                        _desc = _tmo
                        _auto_blocked.add(_bip, ttl=conf.MIKROTIK_SHORT_BLOCK_SECONDS + _delay, short=True)
                    else:
                        _auto_blocked.add(_bip)

                    async def _do_autoblock(bip=_bip, comment=_comment, tmo=_tmo, description=_desc):
                        _steps = escalation.parse(conf.MIKROTIK_ESCALATION) if comment == "sentinel-auto" else []
                        if _steps:
                            tmo = description = await asyncio.to_thread(
                                escalation.next_timeout, bip, _steps, record=False) or tmo
                        # its own threads: a router that does not answer must not hold up the storing of attacks
                        ok, err = await asyncio.get_running_loop().run_in_executor(
                            mikrotik.POOL, mikrotik.block_ip, bip, comment, tmo)
                        if ok and mikrotik.already_blocked(err):
                            return                  # still blocked: nothing new to record or announce
                        if ok:
                            if _steps:
                                await asyncio.to_thread(escalation.next_timeout, bip, _steps)
                            _audit("system", "mikrotik_autoblock", bip)
                            await _notify_block(bip, comment, description)
                        else:
                            if mikrotik.is_pending(bip):
                                print(f"mikrotik: {bip} waits for the router: {err}", flush=True)
                                return              # it is sent when the router answers again
                            _auto_blocked.discard(bip)  # retry on the next attack
                            # Previously without a trace: automatic blocking did not work
                            # the whole time and there was nothing about it in the log.
                            print(f"mikrotik: automatic block of {bip} failed: {err}",
                                  flush=True)
                            _audit("system", "mikrotik_autoblock_fail", f"{bip}: {err}"[:200])

                    _later(_do_autoblock(), _delay, (_bip, _comment, _tmo))
        if ev.get("type") == "maze_hit":        # counted above, nothing more to say about it
            _maze_delay(ev)
            continue
        # SIEM export — stream of attacks to OpenSearch/Elasticsearch
        if ev.get("type") in ("attack", "ban") and ev.get("source") != "demo":
            siem_export.push({
                "@timestamp": ev.get("ts") or datetime.now().isoformat(),
                "src_ip": ev.get("src_ip") or ev.get("ip"),
                "protocol": ev.get("protocol"), "dst_port": ev.get("dst_port"),
                "country": ev.get("country"), "isp": ev.get("isp"),
                "type": ev.get("type"),
            })
        # Threat-intel: mark known-bad IPs (enriches the event for the globe/UI)
        if ev.get("type") in ("attack", "ban"):
            _ti_ip = ev.get("src_ip") or ev.get("ip") or ""
            if _ti_ip and threatintel.is_known_bad(_ti_ip):
                ev["known_bad"] = True
                # auto-block known-bad on MikroTik (opt-in, HOME only)
                if (conf.THREATINTEL_AUTOBLOCK and conf.router_blocking() and conf.MIKROTIK_AUTO_BLOCK
                        and ev.get("source") not in ("webhook", "demo") and not ev.get("no_block")
                        and conf.MODE_TYPE == "home" and _auto_blocked.may(_ti_ip, short)
                        and _is_public_ip(_ti_ip) and not _auto_block_ignored(_ti_ip)):
                    _ti_comment, _ti_tmo = "sentinel-threatintel", "4w"
                    if short:
                        _ti_comment, _ti_tmo = mikrotik.shortened(_ti_comment, _ti_tmo)
                        _auto_blocked.add(_ti_ip, ttl=conf.MIKROTIK_SHORT_BLOCK_SECONDS + _maze_delay(ev), short=True)
                    else:
                        _auto_blocked.add(_ti_ip)

                    async def _do_ti_block(bip=_ti_ip, comment=_ti_comment, tmo=_ti_tmo):
                        ok, out = await asyncio.get_running_loop().run_in_executor(
                            mikrotik.POOL, mikrotik.block_ip, bip, comment, tmo)
                        if ok and mikrotik.already_blocked(out):
                            return
                        if ok:
                            _audit("system", "threatintel_autoblock", bip)
                            await _notify_block(bip, comment, tmo)
                        elif not mikrotik.is_pending(bip):
                            _auto_blocked.discard(bip)

                    _later(_do_ti_block(), _maze_delay(ev), (_ti_ip, _ti_comment, _ti_tmo))

        # Watchlist hit — extra log event + push notifikace
        if ev.get("type") in ("attack", "ban"):
            _watch_ip = ev.get("src_ip") or ev.get("ip") or ""
            if _watch_ip and alerts.is_watched(_watch_ip):
                ev["_watched"] = True
                _wk = dict(ip=_watch_ip, proto=ev.get('protocol', '?'), country=ev.get('country', '?'))
                alerts.notify(texts.t("watch_title"), texts.t("watch_body", **_wk), group=_watch_ip, kind="attack")
                try:
                    _broadcast_queue.put_nowait({
                        "type": "log", "level": "attack", "source": "watchlist",
                        "ts": ev.get("ts") or datetime.now().isoformat(),
                        **texts.log_event("watch_log", **_wk),
                    })
                except asyncio.QueueFull:
                    pass
        # Response playbooky — pravidla → akce (block/notify/tag)
        if ev.get("type") in ("attack", "ban"):
            try:
                playbooks.evaluate(ev)
            except Exception:
                pass
        public = ev.get("type") in _PUBLIC_EVENTS
        for ws in list(_clients):
            if ws in _clients_auth:
                _deliver(ws, ev)
            elif public:
                _deliver(ws, _globe_event(ev))


# Result of the configuration self-test (filled by _config_selftest, read by /healthz)
_selftest: dict = {"ran": False, "checks": []}


async def _tcp_ok(host: str, port: int, timeout: float = 4.0) -> bool:
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _config_selftest():
    """After startup checks reachability of configured hosts; result goes to the log + /healthz."""
    await asyncio.sleep(5)  # nech moduly nastartovat
    checks = []

    async def _check(name: str, enabled: bool, host: str, port: int):
        if not enabled or not host:
            return
        ok = await _tcp_ok(host, port)
        checks.append({"name": name, "host": f"{host}:{port}", "ok": ok})
        if not ok:
            _log_buffer.append({
                "type": "log", "level": "warn", "source": "selftest",
                "ts": datetime.now().isoformat(),
                **texts.log_event("selftest_down", name=name, host=f"{host}:{port}")})

    await _check("mikrotik", bool(conf.MIKROTIK_HOST) and conf.MIKROTIK_PUSH, conf.MIKROTIK_HOST, 22)
    await _check("proxy", bool(conf.PROXY_SERVER), conf.PROXY_SERVER, 22)
    for h in conf.PIHOLE_HOSTS:
        await _check(f"pihole:{h}", True, h, 443)

    _selftest["ran"] = True
    _selftest["checks"] = checks
    _selftest["ts"] = datetime.now().isoformat()
    bad = [c["name"] for c in checks if not c["ok"]]
    _log_buffer.append({
        "type": "log", "level": "warn" if bad else "good", "source": "selftest",
        "ts": datetime.now().isoformat(),
        **(texts.log_event("selftest_bad", n=len(bad), names=", ".join(bad))
           if bad else texts.log_event("selftest_ok", n=len(checks)))})

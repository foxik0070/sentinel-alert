import asyncio
import hashlib
import hmac
import secrets
import json as _json_mod
import logging
import os
import random
import re
import socket
import sqlite3
import threading
import ssl
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Set

from fastapi import Body, FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

import alerts
import blocklist
import bridge
import collector
import conf
import ldapauth
import db_init
import fsc
import geoip
import honeypot
import intel_ext
import mqtt_pub
import playbooks
import siem_export
import mikrotik
import pihole
import proxy_monitor
import tasks
import threatintel
import totp
import workmode

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")

# Priority: env var > conf file > auto-detect
_env_lat = os.environ.get("SENTINEL_HOME_LAT")
_env_lon = os.environ.get("SENTINEL_HOME_LON")
_lat = float(_env_lat) if _env_lat else conf.HOME_LAT
_lon = float(_env_lon) if _env_lon else conf.HOME_LON
HOME_LAT = _lat if _lat else 49.8209
HOME_LON = _lon if _lon else 18.2625
HOME_IP = os.environ.get("SENTINEL_HOME_IP") or conf.HOME_IP or None
HOME_COUNTRY = None
HOME_ISP = None
HOME_AUTODETECT = not (_lat and _lon)


async def _detect_home():
    """Public-IP lookup → GeoIP → set HOME_*. Env values win when both set."""
    global HOME_IP, HOME_LAT, HOME_LON, HOME_COUNTRY, HOME_ISP
    try:
        import httpx
        async with httpx.AsyncClient(timeout=5.0) as client:
            for url in ("https://api.ipify.org?format=json",
                        "https://ifconfig.co/json"):
                try:
                    r = await client.get(url)
                    ip = (r.json() or {}).get("ip")
                    if ip:
                        HOME_IP = HOME_IP or ip
                        break
                except Exception:
                    continue
    except Exception as e:
        print(f"home: public-IP lookup failed: {e}")
        return
    if not HOME_IP:
        return
    lat, lon, country, isp = geoip.lookup(HOME_IP)
    HOME_COUNTRY, HOME_ISP = country, isp
    if HOME_AUTODETECT and (lat or lon):
        HOME_LAT, HOME_LON = lat, lon
    print(f"HOME = {HOME_IP} ({HOME_COUNTRY}) @ {HOME_LAT},{HOME_LON}")

_clients: Set[WebSocket] = set()
# Prihlasene klienty se rozlisuji, protoze websocket NEMEL ZADNOU autentizaci:
# kazda udalost z fronty — inventar LAN (`device`), stav sledovanych stroju
# (`host`: OS, jadro, CVE, firewall), logy, vysledky kontrol sluzeb — sla
# komukoli, kdo se pripojil. Tim se obchazelo uzavreni /api/fsc/* a dalsich
# REST cest: tatáz data tekla otevrenym kanalem.
_clients_auth: Set[WebSocket] = set()
# Co smi videt neprihlaseny: jen to, co kresli verejny globus.
_VEREJNE_UDALOSTI = frozenset({"attack", "ban"})
_broadcast_queue: asyncio.Queue = asyncio.Queue(maxsize=2048)
_log_buffer: deque = deque(maxlen=400)
_proxy_attack_history: deque = deque(maxlen=500)  # last 24h proxy attacks
_loop: asyncio.AbstractEventLoop | None = None


def _query(sql, params=()):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


async def _heartbeat_loop():
    """Send heartbeat to Sentinel every 60 seconds to keep agent ONLINE."""
    while True:
        await asyncio.sleep(60)
        await bridge.send_heartbeat()


_auto_blocked: set = set()   # IP už poslané na MikroTik v této session
_auto_hits: dict = {}        # ip -> počet útoků (pro auto_block threshold)


def _auto_block_ignored(ip: str) -> bool:
    """Adresa ze site v [mikrotik] auto_block_ignore se neblokuje (whitelist)."""
    mikrotik.IGNORE = conf.MIKROTIK_AUTO_BLOCK_IGNORE
    return mikrotik.je_na_whitelistu(ip)


def _is_public_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
    except ValueError:
        return False


async def _broadcaster():
    while True:
        ev = await _broadcast_queue.get()
        if ev.get("type") == "log":
            _log_buffer.append(ev)
        # MikroTik auto-block (pouze HOME instance): fail2ban ban → hned,
        # honeypot/proxy útok → po dosažení prahu zásahů z jedné IP
        # Udalosti z webhooku (autorizace read-only tokenem) se NIKDY
        # neblokuji — jinak by drzitel tokenu pro cteni nechal zablokovat
        # na firewallu libovolnou adresu.
        if (conf.MIKROTIK_AUTO_BLOCK and conf.MIKROTIK_HOST
                and conf.MODE_TYPE == "home"
                and ev.get("type") in ("attack", "ban")
                and ev.get("source") != "webhook"):
            _bip = ev.get("src_ip") or ev.get("ip") or ""
            if (_bip and _bip not in _auto_blocked and _is_public_ip(_bip)
                    and not _auto_block_ignored(_bip)):
                _auto_hits[_bip] = _auto_hits.get(_bip, 0) + 1
                if len(_auto_hits) > 5000:
                    _auto_hits.clear()
                threshold = 1 if ev.get("type") == "ban" else conf.MIKROTIK_AUTO_BLOCK_THRESHOLD
                if _auto_hits[_bip] >= threshold:
                    _auto_blocked.add(_bip)

                    # Honeypot nema legitimni navstevniky: blokace na rok.
                    if ev.get("source") == "honeypot":
                        _kom, _tmo = "sentinel-honeypot", ""
                        _popis = f"{conf.MIKROTIK_HONEYPOT_BLOCK_DAYS}d"
                    else:
                        _kom, _tmo = "sentinel-auto", "1w"
                        _popis = _tmo

                    async def _do_autoblock(bip=_bip, kom=_kom, tmo=_tmo, popis=_popis):
                        ok, err = await asyncio.to_thread(
                            mikrotik.block_ip, bip, kom, tmo)
                        if ok:
                            _audit("system", "mikrotik_autoblock", bip)
                            await _notify_block(bip, kom, popis)
                        else:
                            _auto_blocked.discard(bip)  # retry při dalším útoku
                            # Drive bez stopy: automaticka blokace nefungovala
                            # celou dobu a v logu po tom nebylo nic.
                            print(f"mikrotik: automaticka blokace {bip} selhala: {err}",
                                  flush=True)
                            _audit("system", "mikrotik_autoblock_fail", f"{bip}: {err}"[:200])

                    asyncio.create_task(_do_autoblock())
        # SIEM export — stream útoků do OpenSearch/Elasticsearch
        if ev.get("type") in ("attack", "ban"):
            siem_export.push({
                "@timestamp": ev.get("ts") or datetime.now().isoformat(),
                "src_ip": ev.get("src_ip") or ev.get("ip"),
                "protocol": ev.get("protocol"), "dst_port": ev.get("dst_port"),
                "country": ev.get("country"), "isp": ev.get("isp"),
                "type": ev.get("type"),
            })
        # Threat-intel: označ known-bad IP (obohatí event pro globus/UI)
        if ev.get("type") in ("attack", "ban"):
            _tip = ev.get("src_ip") or ev.get("ip") or ""
            if _tip and threatintel.is_known_bad(_tip):
                ev["known_bad"] = True
                # auto-block known-bad na MikroTiku (opt-in, jen HOME)
                if (conf.THREATINTEL_AUTOBLOCK and conf.MIKROTIK_HOST
                        and ev.get("source") != "webhook"
                        and conf.MODE_TYPE == "home" and _tip not in _auto_blocked
                        and _is_public_ip(_tip) and not _auto_block_ignored(_tip)):
                    _auto_blocked.add(_tip)

                    async def _do_ti_block(bip=_tip):
                        ok, _ = await asyncio.to_thread(
                            mikrotik.block_ip, bip, "sentinel-threatintel", "4w")
                        if ok:
                            _audit("system", "threatintel_autoblock", bip)
                            await _notify_block(bip, "sentinel-threatintel", "4w")
                        else:
                            _auto_blocked.discard(bip)

                    asyncio.create_task(_do_ti_block())

        # Watchlist hit — extra log event + push notifikace
        if ev.get("type") in ("attack", "ban"):
            _wip = ev.get("src_ip") or ev.get("ip") or ""
            if _wip and alerts.is_watched(_wip):
                ev["_watched"] = True
                alerts.notify("WATCHLIST HIT",
                              f"{_wip} — {ev.get('protocol', '?')} ({ev.get('country', '?')})")
                try:
                    _broadcast_queue.put_nowait({
                        "type": "log", "level": "attack", "source": "watchlist",
                        "ts": ev.get("ts") or datetime.now().isoformat(),
                        "msg": f"⭐ WATCHLIST {_wip} — {ev.get('protocol', '?')} ({ev.get('country', '?')})",
                    })
                except asyncio.QueueFull:
                    pass
        # Response playbooky — pravidla → akce (block/notify/tag)
        if ev.get("type") in ("attack", "ban"):
            try:
                playbooks.evaluate(ev)
            except Exception:
                pass
        dead = []
        verejna = ev.get("type") in _VEREJNE_UDALOSTI
        for ws in list(_clients):
            if not verejna and ws not in _clients_auth:
                continue
            try:
                await ws.send_json(ev)
            except Exception:
                dead.append(ws)
        for ws in dead:
            _clients.discard(ws)
            _clients_auth.discard(ws)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_init.init()
    alerts.configure(
        enabled=conf.ALERTS_ENABLED,
        ntfy_url=conf.ALERTS_NTFY_URL,
        telegram_token=conf.ALERTS_TELEGRAM_TOKEN,
        telegram_chat=conf.ALERTS_TELEGRAM_CHAT,
        slack_webhook=conf.ALERTS_SLACK_WEBHOOK,
        discord_webhook=conf.ALERTS_DISCORD_WEBHOOK,
        rocketchat_webhook=conf.ALERTS_ROCKETCHAT_WEBHOOK,
        smtp_host=conf.ALERTS_SMTP_HOST, smtp_port=conf.ALERTS_SMTP_PORT,
        smtp_user=conf.ALERTS_SMTP_USER, smtp_pass=conf.ALERTS_SMTP_PASS,
        smtp_to=conf.ALERTS_SMTP_TO,
        syslog_host=conf.ALERTS_SYSLOG_HOST, syslog_port=conf.ALERTS_SYSLOG_PORT,
    )
    await _detect_home()
    await honeypot.start(_broadcast_queue,
                        ssh_port=conf.HONEYPOT_SSH_PORT,
                        http_port=conf.HONEYPOT_HTTP_PORT,
                        extra=conf.HONEYPOT_EXTRA)
    fsc.start()
    blocklist.start()
    threatintel.start(conf.THREATINTEL_ENABLED)
    global _loop
    _loop = asyncio.get_event_loop()
    # Klic se bere z konfigurace ([scanner] ssh_key). Driv tu byla natvrdo
    # cesta vedle kodu, kterou balicek nevozi — MikroTik i monitor proxy tak
    # na balickove instalaci SSH nikdy neprosly a nikdo se to nedozvedel.
    proxy_monitor.start(
        server=conf.PROXY_SERVER,
        ssh_user=conf.PROXY_SSH_USER,
        log_files=conf.PROXY_LOG_FILES,
        ssh_key=conf.SSH_KEY,
    )
    mikrotik.IGNORE = conf.MIKROTIK_AUTO_BLOCK_IGNORE  # whitelist pro vsechny blokace
    mikrotik.start(
        host=conf.MIKROTIK_HOST,
        ssh_user=conf.MIKROTIK_SSH_USER,
        ssh_key=conf.SSH_KEY,
    )
    pihole.start(
        hosts=conf.PIHOLE_HOSTS,
        primary=conf.PIHOLE_PRIMARY,
        password=conf.PIHOLE_PASSWORD,
    )
    siem_export.start(conf.SIEM_URL, conf.SIEM_INDEX, conf.SIEM_USER, conf.SIEM_PASSWORD)
    mqtt_pub.start(conf.MQTT_HOST, conf.MQTT_PORT, conf.MQTT_USER,
                   conf.MQTT_PASSWORD, conf.MQTT_PREFIX)

    # Response playbooky — callbacky do MikroTik / alertů / logu
    def _pb_block(ip, comment):
        if conf.MIKROTIK_HOST and conf.MODE_TYPE == "home" and ip not in _auto_blocked:
            _auto_blocked.add(ip)
            def _do():
                ok, _ = mikrotik.block_ip(ip, comment, "4w")
                if ok:
                    _audit("system", "playbook_block", ip)
                else:
                    _auto_blocked.discard(ip)
            threading.Thread(target=_do, daemon=True).start()

    def _pb_notify(title, msg):
        alerts.notify(title, msg)
        try:
            _broadcast_queue.put_nowait({"type": "log", "level": "warn", "source": "playbook",
                                         "ts": datetime.now().isoformat(), "msg": f"{title}: {msg}"})
        except asyncio.QueueFull:
            pass

    def _pb_tag(ip, tag):
        try:
            _broadcast_queue.put_nowait({"type": "log", "level": "attack", "source": "playbook",
                                         "ts": datetime.now().isoformat(), "msg": f"⚑ {tag}: {ip}"})
        except asyncio.QueueFull:
            pass

    playbooks.set_callbacks(block=_pb_block, notify=_pb_notify, tag=_pb_tag)

    def _sniproxy_attack(ev: dict):
        entry = {**ev, "source": "proxy"}
        _proxy_attack_history.append(entry)
        # Prune entries older than 24h
        from datetime import timedelta
        cutoff = datetime.now() - timedelta(hours=24)
        while _proxy_attack_history and _proxy_attack_history[0].get("ts", "") < cutoff.isoformat():
            _proxy_attack_history.popleft()
        # Persist to DB so events survive restarts (skip exact duplicates)
        try:
            conn = sqlite3.connect(DB_PATH)
            dup = conn.execute(
                "SELECT 1 FROM attacks WHERE ts=? AND src_ip=? AND dst_port=? AND protocol=? AND payload=?",
                (ev["ts"], ev["src_ip"], ev["dst_port"], ev["protocol"], ev.get("domain", "")),
            ).fetchone()
            if not dup:
                conn.execute(
                    "INSERT INTO attacks "
                    "(ts, src_ip, dst_port, protocol, payload, country, lat, lon, isp) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (ev["ts"], ev["src_ip"], ev["dst_port"], ev["protocol"],
                     ev.get("domain", ""), ev.get("country", ""),
                     ev.get("lat", 0), ev.get("lon", 0), ev.get("isp", "")),
                )
                conn.commit()
            conn.close()
        except Exception:
            pass
        try:
            _broadcast_queue.put_nowait(entry)
            _broadcast_queue.put_nowait({
                "type": "log", "level": "attack", "source": "proxy",
                "ts": ev["ts"],
                "msg": f"{ev['protocol'].upper()} :{ev['dst_port']} ← {ev['src_ip']} ({ev.get('country','?')}) [{ev.get('domain','')}]",
            })
        except asyncio.QueueFull:
            pass

    proxy_monitor.set_attack_callback(_sniproxy_attack)

    def _proxy_warn(ev: dict):
        try:
            _broadcast_queue.put_nowait(ev)
        except asyncio.QueueFull:
            pass
        asyncio.run_coroutine_threadsafe(bridge.forward(ev), _loop)

    proxy_monitor.set_warn_callback(_proxy_warn)

    async def _ban_watcher():
        """Watch ban_history and active_users for changes; emit log events."""
        import sqlite3 as _sl
        prev_bans: dict = {}   # proto -> total count
        prev_users: int = -1
        first_run = True
        while True:
            await asyncio.sleep(60)
            try:
                conn = _sl.connect(DB_PATH, timeout=10)
                ban_rows = conn.execute(
                    "SELECT COALESCE(protocol,'fail2ban') AS proto, COUNT(*) AS n "
                    "FROM ban_history GROUP BY proto"
                ).fetchall()
                user_count = conn.execute("SELECT COUNT(*) FROM active_users").fetchone()[0]
                conn.close()

                now = datetime.now().isoformat()

                # ban_history changes
                cur_bans = {p: n for p, n in ban_rows}
                def _emit(ev):
                    # broadcaster appends log-type events to _log_buffer; avoid double-add
                    try: _broadcast_queue.put_nowait(ev)
                    except asyncio.QueueFull: _log_buffer.append(ev)

                if first_run:
                    for proto, n in cur_bans.items():
                        _emit({"type": "log", "level": "info", "source": proto,
                               "ts": now, "msg": f"{n} {proto.upper()} ban(s) in DB"})
                else:
                    for proto, n in cur_bans.items():
                        diff = n - prev_bans.get(proto, 0)
                        if diff > 0:
                            _emit({"type": "log", "level": "attack", "source": proto,
                                   "ts": now, "msg": f"+{diff} new {proto.upper()} ban(s) added"})
                prev_bans = cur_bans

                # active_users changes
                if user_count != prev_users:
                    if prev_users >= 0:
                        diff = user_count - prev_users
                        sign = "+" if diff > 0 else ""
                        _emit({"type": "log", "level": "info", "source": "who",
                               "ts": now,
                               "msg": f"active users: {user_count} ({sign}{diff} change)"})
                    else:
                        _emit({"type": "log", "level": "good", "source": "who",
                               "ts": now, "msg": f"active users: {user_count} session(s)"})
                prev_users = user_count

                first_run = False
            except Exception:
                pass

    async def _anomaly_watcher():
        """Detekce spike — útoky za posledních 10 min výrazně nad baseline (24h průměr)."""
        await asyncio.sleep(180)  # nech nasbírat data
        last_alert = 0.0
        while True:
            await asyncio.sleep(300)  # kontrola po 5 min
            try:
                recent = _query(
                    "SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')"
                )[0]["n"]
                # baseline: průměr na 10 min za posledních 24h (bez posledních 10 min)
                base_total = _query(
                    "SELECT COUNT(*) AS n FROM attacks "
                    "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-24 hours') AND ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')"
                )[0]["n"]
                baseline = base_total / (143 or 1)  # 143 desetiminutových oken ve 24h
            except Exception:
                continue
            # spike: aspoň 10 útoků a ≥3× baseline; anti-spam 30 min
            if (recent >= 10 and baseline >= 1 and recent >= 3 * baseline
                    and time.time() - last_alert > 1800):
                last_alert = time.time()
                factor = round(recent / baseline, 1)
                alerts.notify("ATTACK SPIKE",
                              f"{recent} útoků za 10 min ({factor}× nad normál)")
                try:
                    _broadcast_queue.put_nowait({
                        "type": "log", "level": "attack", "source": "anomaly",
                        "ts": datetime.now().isoformat(),
                        "msg": f"⚠ ATTACK SPIKE: {recent} útoků/10min ({factor}× baseline)"})
                except asyncio.QueueFull:
                    pass

    async def _mqtt_publisher():
        """Periodicky publikuje metriky přes MQTT pro Home Assistant (á 60 s)."""
        if not conf.MQTT_HOST:
            return
        while True:
            await asyncio.sleep(60)
            try:
                s = stats_summary()
                mqtt_pub.publish({
                    "attacks_today": s.get("attacks_today", 0),
                    "attacks_last_hour": s.get("attacks_last_hour", 0),
                    "top_vector": s.get("top_vector") or "none",
                    "hot_country": s.get("hot_country") or "none",
                    "devices_online": s.get("devices_online", 0),
                    "devices_total": s.get("devices_total", 0),
                    "pihole_block_pct": s.get("pihole_block_pct") or 0,
                })
            except Exception:
                pass

    async def _alerts_watcher():
        """Nové zařízení v LAN / zařízení offline → log event + push notifikace."""
        prev_macs: set | None = None
        prev_online: dict = {}
        while True:
            await asyncio.sleep(120)
            try:
                rows = _query("SELECT mac, ip, hostname, is_online FROM devices")
            except Exception:
                continue
            macs = {r["mac"] for r in rows}
            if prev_macs is not None:
                for r in rows:
                    name = r.get("hostname") or r.get("ip") or r["mac"]
                    if r["mac"] not in prev_macs:
                        alerts.notify("NEW DEVICE", f"{name} ({r.get('ip', '?')}) se objevilo v LAN")
                        try:
                            _broadcast_queue.put_nowait({
                                "type": "log", "level": "warn", "source": "alerts",
                                "ts": datetime.now().isoformat(),
                                "msg": f"NEW DEVICE in LAN: {name} ({r.get('ip', '?')})",
                            })
                        except asyncio.QueueFull:
                            pass
                    elif prev_online.get(r["mac"]) is True and not r["is_online"]:
                        alerts.notify("DEVICE OFFLINE", f"{name} ({r.get('ip', '?')}) přestalo odpovídat")
                        try:
                            _broadcast_queue.put_nowait({
                                "type": "log", "level": "warn", "source": "alerts",
                                "ts": datetime.now().isoformat(),
                                "msg": f"DEVICE OFFLINE: {name} ({r.get('ip', '?')})",
                            })
                        except asyncio.QueueFull:
                            pass
            prev_macs = macs
            prev_online = {r["mac"]: bool(r["is_online"]) for r in rows}

    async def _daily_jobs():
        """04:30 DB údržba (retence, indexy, VACUUM) · 06:00 denní HTML report."""
        from datetime import timedelta
        try:
            conn = sqlite3.connect(DB_PATH)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ban_ip ON ban_history(ip)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ban_ts ON ban_history(timestamp)")
            conn.commit()
            conn.close()
        except Exception:
            pass
        while True:
            now = datetime.now()
            jobs = []
            for hh, mm, kind in ((3, 0, "cve"), (4, 0, "backup"), (4, 30, "db"), (6, 0, "report")):
                t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
                if t <= now:
                    t += timedelta(days=1)
                jobs.append((t, kind))
            t, kind = min(jobs)
            await asyncio.sleep(max(1, (t - datetime.now()).total_seconds()))
            try:
                if kind == "db":
                    conn = sqlite3.connect(DB_PATH, timeout=30)
                    cutoff = f"-{conf.DB_RETENTION_DAYS} day"
                    n1 = conn.execute("DELETE FROM attacks WHERE ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?)", (cutoff,)).rowcount
                    n2 = conn.execute("DELETE FROM ban_history WHERE timestamp < strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?)", (cutoff,)).rowcount
                    conn.commit()
                    conn.execute("VACUUM")
                    if conf.MIKROTIK_HOST:
                        _vyprsele = await asyncio.to_thread(
                            mikrotik.expire_permanent, "sentinel-honeypot",
                            conf.MIKROTIK_HONEYPOT_BLOCK_DAYS)
                        for _ip in _vyprsele:
                            _audit("system", "mikrotik_honeypot_expire", _ip)
                    conn.close()
                    msg = f"DB maintenance: pruned {n1} attacks, {n2} bans (retention {conf.DB_RETENTION_DAYS}d), VACUUM done"
                elif kind == "backup":
                    path = await asyncio.to_thread(_make_db_backup)
                    # retence: nech posledních 7 záloh
                    backs = sorted(f for f in os.listdir(BACKUP_DIR) if f.endswith(".db"))
                    for old in backs[:-7]:
                        os.remove(os.path.join(BACKUP_DIR, old))
                    size_mb = os.path.getsize(path) / 1e6
                    msg = f"DB backup: {os.path.basename(path)} ({size_mb:.1f} MB), keeping last 7"
                    # Volitelná offsite kopie přes rsync
                    if conf.BACKUP_RSYNC_TARGET:
                        try:
                            import subprocess as _sp
                            await asyncio.to_thread(
                                _sp.run,
                                ["rsync", "-a", "-e",
                                 f"ssh -i {os.path.join(BASE_DIR, 'conf', 'id_ed25519')} -o StrictHostKeyChecking=accept-new",
                                 path, conf.BACKUP_RSYNC_TARGET],
                                timeout=120, check=False)
                            msg += f" → rsync {conf.BACKUP_RSYNC_TARGET}"
                        except Exception:
                            msg += " (rsync selhal)"
                elif kind == "cve":
                    # Plánovaný bezpečnostní sken hostů (fsc) na pozadí
                    import threading as _th
                    _th.Thread(target=fsc.run_full_scan, daemon=True).start()
                    msg = "CVE/security scan triggered (scheduled)"
                else:
                    os.makedirs(REPORTS_DIR, exist_ok=True)
                    name = f"report-{datetime.now():%Y-%m-%d}.html"
                    with open(os.path.join(REPORTS_DIR, name), "w") as f:
                        f.write(_generate_report_html())
                    files = sorted(f for f in os.listdir(REPORTS_DIR) if f.endswith(".html"))
                    for old in files[:-30]:
                        os.remove(os.path.join(REPORTS_DIR, old))
                    msg = f"Daily report generated: {name}"
                _broadcast_queue.put_nowait({
                    "type": "log", "level": "good", "source": "system",
                    "ts": datetime.now().isoformat(), "msg": msg,
                })
            except Exception:
                pass

    bg = [
        asyncio.create_task(_broadcaster()),
        asyncio.create_task(_alerts_watcher()),
        asyncio.create_task(_mqtt_publisher()),
        asyncio.create_task(_anomaly_watcher()),
        asyncio.create_task(_daily_jobs()),
        asyncio.create_task(_heartbeat_loop()),
        asyncio.create_task(tasks.periodic_scanner(_broadcast_queue)),
        asyncio.create_task(tasks.periodic_collector(_broadcast_queue)),
        asyncio.create_task(tasks.enrich_unknown_isp(_broadcast_queue)),
        asyncio.create_task(tasks.periodic_who_collector(_broadcast_queue)),
        asyncio.create_task(_svc_bg_loop()),
        asyncio.create_task(_ban_watcher()),
    ]
    _log_buffer.append({"type": "log", "level": "good", "source": "system",
                        "ts": datetime.now().isoformat(), "msg": "Sentinel-Alert online"})
    asyncio.create_task(_config_selftest())
    try:
        yield
    finally:
        # Graceful shutdown — persist stavu a čisté ukončení tasků
        print("Sentinel-Alert: graceful shutdown…")
        try:
            proxy_monitor.save_state()
        except Exception:
            pass
        for t in bg:
            t.cancel()
        # Uzavři WS spojení klientů
        for ws in list(_clients):
            try:
                await ws.close()
            except Exception:
                pass


# Výsledek self-testu konfigurace (naplní _config_selftest, čte /healthz)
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
    """Po startu ověří dostupnost nakonfigurovaných hostů; výsledek do logu + /healthz."""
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
                "msg": f"SELF-TEST: {name} nedostupný ({host}:{port})"})

    await _check("mikrotik", bool(conf.MIKROTIK_HOST), conf.MIKROTIK_HOST, 22)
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
        "msg": (f"SELF-TEST: {len(bad)} host(ů) nedostupných — {', '.join(bad)}"
                if bad else f"SELF-TEST: všech {len(checks)} hostů OK")})


_START_TIME = time.time()

app = FastAPI(lifespan=lifespan)

# GZip velké JSON odpovědi (fsc/data, pihole, trends…)
from fastapi.middleware.gzip import GZipMiddleware
app.add_middleware(GZipMiddleware, minimum_size=1024)


# Bezpečnostní hlavičky na všechny odpovědi. CSP je volnější kvůli inline
# stylům/skriptům a globe textuře z unpkg.com — utažení by chtělo refaktor.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "img-src 'self' data: https:; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: https:; "
        "frame-ancestors 'self'"
    ),
}


# Obecný API rate-limit — sliding window per IP na /api/ (mimo /metrics, /ws)
_api_hits: dict = {}
_API_RATE_MAX = conf.API_RATE_LIMIT  # req / okno
_API_RATE_WINDOW = 60


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    path = request.url.path
    if _API_RATE_MAX > 0 and path.startswith("/api/") and not path.startswith("/api/webhook"):
        ip = request.client.host if request.client else "?"
        now = time.time()
        hits = [t for t in _api_hits.get(ip, []) if now - t < _API_RATE_WINDOW]
        if len(hits) >= _API_RATE_MAX:
            return JSONResponse({"error": "rate limited"}, status_code=429)
        hits.append(now)
        _api_hits[ip] = hits
        if len(_api_hits) > 10000:
            # evikce jen prošlých oken — nesmí resetovat aktivní limity všem naráz
            cutoff = now - _API_RATE_WINDOW
            for k in [k for k, v in _api_hits.items() if not v or v[-1] < cutoff]:
                del _api_hits[k]
    resp = await call_next(request)
    for k, v in _SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    return resp


@app.get("/healthz")
def healthz(request: Request):
    """Health check pro monitoring. Bez prihlaseni jen stav (ok/degraded),
    podrobnosti (pocty, moduly) az po prihlaseni nebo s API tokenem."""
    db_ok = False
    attacks = devices = 0
    try:
        rows = _query("SELECT (SELECT COUNT(*) FROM attacks) AS a, "
                      "(SELECT COUNT(*) FROM devices) AS d")
        attacks, devices = rows[0]["a"], rows[0]["d"]
        db_ok = True
    except Exception:
        pass
    ph = pihole.data_store.get("instances", {})
    ph_connected = sum(1 for i in ph.values() if i.get("connected"))
    ok = db_ok
    if not _is_authed(request):
        return JSONResponse({"status": "ok" if ok else "degraded"}, status_code=200 if ok else 503)
    return JSONResponse(
        {
            "status": "ok" if ok else "degraded",
            "uptime_s": int(time.time() - _START_TIME),
            "db": {"ok": db_ok, "attacks": attacks, "devices": devices},
            "modules": {
                "honeypot": True,
                "pihole_instances": len(ph),
                "pihole_connected": ph_connected,
                "mikrotik": bool(conf.MIKROTIK_HOST),
                "ws_clients": len(_clients),
            },
            "selftest": _selftest,
        },
        status_code=200 if ok else 503,
    )


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ── Auth helpers ──────────────────────────────────────────────────────────────
_AUTH_COOKIE = "sa_token"
_TOKEN_TTL   = 86400 * 7  # 7 days


def _make_token(role: str = "a") -> str:
    ts = str(int(time.time()))
    payload = f"{ts}.{role}"
    sig = hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _token_role(token: str | None) -> str | None:
    """Vrací roli ('a'=admin, 'v'=viewer) platného tokenu, jinak None."""
    if not token:
        return None
    try:
        parts = token.split(".")
        # zpětná kompatibilita: starý formát ts.sig (bez role) = admin
        if len(parts) == 2:
            ts_str, sig = parts
            payload, role = ts_str, "a"
        else:
            ts_str, role, sig = parts[0], parts[1], parts[2]
            payload = f"{ts_str}.{role}"
        if int(time.time()) - int(ts_str) > _TOKEN_TTL:
            return None
        expected = hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        return role if hmac.compare_digest(expected, sig) else None
    except Exception:
        return None


def _verify_token(token: str | None) -> bool:
    return _token_role(token) is not None


def _has_api_token(request: Request) -> bool:
    """Read-only API token z hlavičky X-API-Token nebo query ?token=."""
    if not conf.AUTH_API_TOKEN:
        return False
    tok = request.headers.get("X-API-Token") or request.query_params.get("token") or ""
    return bool(tok) and hmac.compare_digest(tok, conf.AUTH_API_TOKEN)


def _has_service_token(request: Request) -> bool:
    """Sentinel service token (header X-Service-Token): only MikroTik block,
    unblock and the blocked list. Never accepted in the query string."""
    if not conf.MIKROTIK_SERVICE_TOKEN:
        return False
    tok = request.headers.get("X-Service-Token") or ""
    return bool(tok) and hmac.compare_digest(tok, conf.MIKROTIK_SERVICE_TOKEN)


def _request_role(request: Request) -> str | None:
    """Role žadatele: cookie token, reverse-proxy trust header, nebo API token (viewer)."""
    role = _token_role(request.cookies.get(_AUTH_COOKIE))
    if role:
        return role
    # Trust reverse-proxy auth (oauth2-proxy/OIDC za proxy)
    # Trust proxy header jen když request přišel z privátní/loopback IP (reverse
    # proxy je lokální) — jinak by šla hlavička spoofovat přímým přístupem na port.
    if conf.AUTH_TRUST_PROXY_HEADER and request.headers.get(conf.AUTH_TRUST_PROXY_HEADER):
        import ipaddress as _ip
        peer = request.client.host if request and request.client else ""
        try:
            a = _ip.ip_address(peer)
            if a.is_private or a.is_loopback:
                return "a"
        except ValueError:
            pass
    return None


def _is_authed(request: Request, allow_token: bool = True, require_admin: bool = False) -> bool:
    """Plný přístup přes session cookie / trust proxy. Viewer role je read-only.
    Read-only API token platí jen pro GET a jen kde allow_token (ne backup/config)."""
    role = _request_role(request)
    if role == "a":
        return True
    if role == "v" and not require_admin and request.method == "GET":
        return True  # viewer: jen čtení
    if allow_token and request.method == "GET" and _has_api_token(request):
        return True
    return False


def _client_ip(request: Request) -> str:
    return request.client.host if request and request.client else "?"


def _init_audit_logger():
    """Strukturovaný JSON audit log s rotací (5×2 MB) vedle DB."""
    import logging
    from logging.handlers import RotatingFileHandler
    lg = logging.getLogger("sentinel.audit")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        try:
            os.makedirs(conf.DATA_DIR, exist_ok=True)
            # delay=True: soubor se otevře až při prvním zápisu (test-friendly)
            h = RotatingFileHandler(
                os.path.join(conf.DATA_DIR, "audit.log"),
                maxBytes=2_000_000, backupCount=5, delay=True)
            h.setFormatter(logging.Formatter("%(message)s"))
            lg.addHandler(h)
        except Exception:
            pass
    return lg


_audit_log = _init_audit_logger()


def _audit(ip: str, action: str, detail: str = ""):
    """Audit log akcí (login, block, config…) do DB + JSON souboru. Nesmí shodit volajícího."""
    try:
        _audit_log.info(_json_mod.dumps({
            "ts": datetime.now().isoformat(), "ip": ip, "action": action, "detail": str(detail)[:500]}))
    except Exception:
        pass
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_log ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts DATETIME, ip TEXT, action TEXT, detail TEXT)")
        conn.execute(
            "INSERT INTO audit_log (ts, ip, action, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(), ip, action, str(detail)[:500]))
        conn.commit()
        conn.close()
    except Exception:
        pass


_login_attempts: dict = {}  # ip -> [unix timestamps posledních pokusů]


def _primo_z_localhostu(request: Request) -> bool:
    """Lokalni (nouzovy) ucet smi jen klient pripojeny PRIMO z loopbacku.

    Pozadavek pres reverzni proxy prichazi taky z 127.0.0.1, ale nese
    X-Forwarded-For / X-Real-IP — takovy se nepocita, jinak by nouzovy ucet
    byl dostupny z celeho internetu.
    """
    import ipaddress
    host = (request.client.host if request.client else "") or ""
    try:
        lo = ipaddress.ip_address(host).is_loopback
    except ValueError:
        lo = False
    pres_proxy = any(h in request.headers for h in ("x-forwarded-for", "x-real-ip", "forwarded"))
    return lo and not pres_proxy


def _lokalni_ucet_povolen(request: Request, heslo: str) -> bool:
    """Prihlaseni je pres LDAP. Lokalni ucet z configu je jen nouzovy: primo
    z localhostu (napr. SSH tunel) a nikdy s vychozim heslem admin."""
    return bool(heslo) and heslo != "admin" and _primo_z_localhostu(request)


@app.post("/api/login")
def login(request: Request, payload: dict = Body(...), response: Response = None):
    ip = _client_ip(request)
    now = time.time()
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < 60]
    if len(attempts) >= 5:
        _audit(ip, "login_ratelimited", payload.get("username", ""))
        return JSONResponse({"ok": False, "error": "Too many attempts — wait a minute"},
                            status_code=429)
    if (payload.get("username") == conf.AUTH_USERNAME
            and payload.get("password") == conf.AUTH_PASSWORD
            and _lokalni_ucet_povolen(request, conf.AUTH_PASSWORD)):
        # 2FA — pokud je nastaven TOTP secret, vyžádat kód
        if conf.AUTH_TOTP_SECRET:
            code = str(payload.get("totp", "")).strip()
            if not code:
                return JSONResponse({"ok": False, "totp_required": True}, status_code=401)
            if not totp.verify(conf.AUTH_TOTP_SECRET, code):
                attempts.append(now)
                _login_attempts[ip] = attempts
                _audit(ip, "login_totp_fail", payload.get("username", ""))
                return JSONResponse({"ok": False, "totp_required": True,
                                     "error": "Invalid 2FA code"}, status_code=401)
        token = _make_token("a")
        response.set_cookie(_AUTH_COOKIE, token, max_age=_TOKEN_TTL, httponly=True, samesite="lax")
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok", payload.get("username", ""))
        return {"ok": True, "role": "admin"}
    # Viewer účet (read-only) — vyžaduje nastavené NEPRÁZDNÉ heslo (jinak by
    # prázdné heslo v configu umožnilo přihlášení komukoli)
    if (conf.AUTH_VIEWER_USERNAME and conf.AUTH_VIEWER_PASSWORD
            and payload.get("username") == conf.AUTH_VIEWER_USERNAME
            and payload.get("password") == conf.AUTH_VIEWER_PASSWORD
            and _lokalni_ucet_povolen(request, conf.AUTH_VIEWER_PASSWORD)):
        token = _make_token("v")
        response.set_cookie(_AUTH_COOKIE, token, max_age=_TOKEN_TTL, httponly=True, samesite="lax")
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok_viewer", payload.get("username", ""))
        return {"ok": True, "role": "viewer"}
    # Bezne prihlaseni je LDAP. Kdyz je LDAP nedostupny, zbyva jen nouzovy
    # lokalni ucet primo z localhostu (viz _lokalni_ucet_povolen).
    try:
        role_ldap = ldapauth.authenticate(payload.get("username", ""),
                                          payload.get("password", ""))
    except Exception as e:
        logging.getLogger("app").error("LDAP prihlaseni selhalo: %s: %s",
                                       type(e).__name__, e)
        role_ldap = None
    if role_ldap:
        token = _make_token(role_ldap)
        response.set_cookie(_AUTH_COOKIE, token, max_age=_TOKEN_TTL,
                            httponly=True, samesite="lax")
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok_ldap", payload.get("username", ""))
        return {"ok": True,
                "role": "admin" if role_ldap == ldapauth.ROLE_ADMIN else "viewer"}

    attempts.append(now)
    _login_attempts[ip] = attempts
    _audit(ip, "login_fail", payload.get("username", ""))
    return JSONResponse({"ok": False, "error": "Invalid credentials"}, status_code=401)


# ── 2FA (TOTP) + read-only API token ──────────────────────────────────────────
_pending_totp: dict = {}  # jednorázový setup secret před potvrzením kódem


@app.get("/api/2fa/status")
def totp_status(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"enabled": bool(conf.AUTH_TOTP_SECRET)}


@app.post("/api/2fa/setup")
def totp_setup(request: Request):
    """Vygeneruje nový secret (zatím neuloží) + otpauth URI pro QR/ruční zadání."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    secret = totp.generate_secret()
    _pending_totp[conf.AUTH_USERNAME] = secret
    return {"secret": secret,
            "uri": totp.provisioning_uri(secret, conf.AUTH_USERNAME)}


@app.post("/api/2fa/enable")
def totp_enable(request: Request, payload: dict = Body(...)):
    """Potvrdí setup ověřením prvního kódu a uloží secret do konfigurace."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    secret = _pending_totp.get(conf.AUTH_USERNAME)
    if not secret:
        return JSONResponse({"ok": False, "error": "Spusť nejdřív setup"}, status_code=400)
    if not totp.verify(secret, str(payload.get("code", ""))):
        return JSONResponse({"ok": False, "error": "Neplatný kód"}, status_code=400)
    _set_conf_value("auth", "totp_secret", secret)
    conf.AUTH_TOTP_SECRET = secret
    _pending_totp.pop(conf.AUTH_USERNAME, None)
    _audit(_client_ip(request), "2fa_enabled", "")
    return {"ok": True}


@app.post("/api/2fa/disable")
def totp_disable(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    _set_conf_value("auth", "totp_secret", "")
    conf.AUTH_TOTP_SECRET = ""
    _audit(_client_ip(request), "2fa_disabled", "")
    return {"ok": True}


@app.get("/api/token")
def api_token_get(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"token": conf.AUTH_API_TOKEN or None}


@app.post("/api/token/generate")
def api_token_generate(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    tok = os.urandom(24).hex()
    _set_conf_value("auth", "api_token", tok)
    conf.AUTH_API_TOKEN = tok
    _audit(_client_ip(request), "api_token_generated", "")
    return {"token": tok}


@app.post("/api/token/revoke")
def api_token_revoke(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    _set_conf_value("auth", "api_token", "")
    conf.AUTH_API_TOKEN = ""
    _audit(_client_ip(request), "api_token_revoked", "")
    return {"ok": True}


def _set_conf_value(section: str, key: str, value: str):
    """Zapíše jednu hodnotu do INI konfigurace (persistentní)."""
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    if not c.has_section(section):
        c.add_section(section)
    c.set(section, key, value)
    os.makedirs(os.path.dirname(conf.CONF_PATH), exist_ok=True)
    with open(conf.CONF_PATH, "w") as f:
        c.write(f)


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie(_AUTH_COOKIE)
    return {"ok": True}


@app.get("/api/auth/status")
def auth_status(request: Request):
    tok = request.cookies.get(_AUTH_COOKIE)
    role = _token_role(tok)
    ok = role is not None
    expires_in = None
    if ok:
        try:
            expires_in = _TOKEN_TTL - (int(time.time()) - int(tok.split(".")[0]))
        except Exception:
            pass
    return {"authenticated": ok, "expires_in": expires_in,
            "role": ("viewer" if role == "v" else "admin") if ok else None}


# Skripty a styly se nacitaly bez verze a staticke soubory nemaji Cache-Control,
# takze prohlizec mohl drzet starou verzi z heuristicke cache — zarizeni pak
# bezelo na kodu z doby pred opravou a vypadalo to jako "oprava nefunguje".
# Verze se proto vklada do URL az pri odeslani stranky; soubory na disku
# zustavaji beze zmeny.
_ASSET_RX = re.compile(r'(?P<attr>src|href)="(?P<path>/static/[^"?]+\.(?:js|css))"')


@app.get("/")
def index():
    path = os.path.join(STATIC_DIR, "index.html")
    try:
        html = open(path, encoding="utf-8").read()
        html = _ASSET_RX.sub(
            lambda m: f'{m.group("attr")}="{m.group("path")}?v={conf.VERSION}"', html)
        # Verze v hlavicce: natvrdo v HTML zastarala (ukazovala 2026.11.006).
        html = html.replace("__VERSION__", conf.VERSION)
        return Response(content=html, media_type="text/html",
                        headers={"Cache-Control": "no-cache"})
    except Exception:
        # Radeji stranka bez cache-bustingu nez zadna.
        return FileResponse(path)


@app.get("/sw.js")
def service_worker():
    # SW musí běžet z root scope, aby pokryl celou aplikaci
    # Nazev cache nese verzi, aby se pri vydani zahodil stary shell. Jinak by
    # service worker servíroval stare skripty i po upgradu balicku.
    try:
        js = open(os.path.join(STATIC_DIR, "sw.js"), encoding="utf-8").read()
        js = re.sub(r"const CACHE = '[^']*'", f"const CACHE = 'sentinel-shell-{conf.VERSION}'", js, count=1)
        return Response(content=js, media_type="application/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})
    except Exception:
        return FileResponse(os.path.join(STATIC_DIR, "sw.js"), media_type="application/javascript",
                            headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


@app.get("/manifest.webmanifest")
def manifest():
    return FileResponse(os.path.join(STATIC_DIR, "manifest.webmanifest"),
                        media_type="application/manifest+json")


@app.get("/api/public/config")
def get_public_config(request: Request):
    """Pro verejny globus: jen poloha domova, zaokrouhlena na 0,1° (~11 km,
    tolik vycte z IP adresy GeoIP kdokoli). Bez IP a bez nastaveni."""
    def _r(v):
        try:
            return round(float(v), 1)
        except (TypeError, ValueError):
            return 0.0
    # Bez prihlaseni nic: verejny globus zrusen, vse je za prihlasenim.
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"home_lat": _r(HOME_LAT), "home_lon": _r(HOME_LON),
            "home_country": HOME_COUNTRY, "work_mode": workmode.is_work()}


@app.get("/api/config")
def get_config(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    s = bridge.status()
    return {
        "home_lat": HOME_LAT, "home_lon": HOME_LON,
        "home_ip": HOME_IP, "home_country": HOME_COUNTRY, "home_isp": HOME_ISP,
        "sentinel_configured": s["configured"],
        "sentinel_enabled": s["enabled"],
        "sentinel_url": s["url"],
        "sentinel_hostname": s["hostname"],
        "sentinel_token_set": s["token_set"],
        # Feature flags for tab visibility
        "scanner_enabled": conf.SCANNER_ENABLED,
        "fsc_enabled": conf.FSC_ENABLED,
        "sniproxy_enabled": bool(conf.PROXY_SERVER),
        "mikrotik_enabled": bool(conf.MIKROTIK_HOST),
        # Aegis is optional: Sentinel blocks for it through the service token,
        # so without the token nothing about Aegis is shown.
        "aegis_enabled":    bool(conf.MIKROTIK_HOST and conf.MIKROTIK_SERVICE_TOKEN),
        "pihole_enabled":   bool(conf.PIHOLE_HOSTS),
        "blocklist_enabled": bool(conf.BLOCKLIST_FILE or conf.MODE_IPS_FILE),
        "blocklist_stats": blocklist.stats(),
        # Work mode
        "work_mode": workmode.is_work(),
        "who_enabled": bool(conf.MODE_WHO_FILE),
        "cluster_order": conf.MODE_CLUSTER_ORDER,
    }


@app.get("/api/who")
def get_who(request: Request):
    """Work mode: return users from WHO file."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return workmode.get_users()


@app.get("/api/active_users")
def get_active_users(request: Request):
    """Work mode: return active users from DB (populated externally by who-collector)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query("SELECT * FROM active_users ORDER BY timestamp DESC")


@app.post("/api/sentinel/configure")
async def sentinel_configure(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    bridge.configure(
        url=payload.get("url"),
        token=payload.get("token"),
        hostname=payload.get("hostname"),
    )
    ok, code, msg = await bridge.ping()
    return {"ok": ok, "status": code, "detail": msg, "config": bridge.status()}


@app.post("/api/sentinel/test")
async def sentinel_test(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    ok, code, msg = await bridge.ping()
    return {"ok": ok, "status": code, "detail": msg}


@app.get("/api/sentinel/debug")
def sentinel_debug(request: Request):
    """Debug endpoint - show current config (safe, no secrets)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {
        "url": bridge.SENTINEL_URL,
        "url_len": len(bridge.SENTINEL_URL or ""),
        "hostname": bridge.SENTINEL_HOSTNAME,
        "hostname_len": len(bridge.SENTINEL_HOSTNAME or ""),
        "token_set": bool(bridge.SENTINEL_TOKEN),
        "token_len": len(bridge.SENTINEL_TOKEN or "") if bridge.SENTINEL_TOKEN else 0,
        "token_first_10": (bridge.SENTINEL_TOKEN or "")[:10] + "...",
    }


@app.post("/api/sentinel/reset")
def sentinel_reset(request: Request):
    """Reset Sentinel configuration."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    bridge.configure(url=None, token=None, hostname=None)
    return {"ok": True, "config": bridge.status()}


@app.get("/api/devices")
def get_devices(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query(
        "SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_online, ports "
        "FROM devices ORDER BY is_online DESC, last_seen DESC"
    )


@app.get("/api/device/{mac}")
def get_device(request: Request, mac: str):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    result = _query(
        "SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_online, ports, ports_checked_at "
        "FROM devices WHERE mac = ?", (mac,)
    )
    if not result:
        return JSONResponse({"error": "not found"}, status_code=404)
    return result[0]


@app.delete("/api/device/{mac}")
async def delete_device(request: Request, mac: str):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM devices WHERE mac = ?", (mac.lower(),))
    conn.commit()
    conn.close()
    data = _load_net_settings()
    data.get("devices", {}).pop(mac.lower(), None)
    _save_net_settings(data)
    return {"ok": True}


@app.get("/api/attacks")
def get_attacks(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query(
        "SELECT id, ts, src_ip, dst_port, protocol, country, lat, lon, isp "
        "FROM attacks WHERE lat != 0 OR lon != 0 "
        "ORDER BY id DESC LIMIT ?", (limit,),
    )


@app.get("/api/bans")
def get_bans(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    bans = _query(
        "SELECT ip, country, lat, lon, isp, timestamp, protocol FROM ban_history "
        "WHERE lat != 0 OR lon != 0 ORDER BY timestamp DESC LIMIT ?", (limit,),
    )
    for b in bans:
        b["src_ip"] = b.get("ip")
        b["dst_port"] = b.get("dst_port") or (443 if b.get("protocol") == "https" else 22)
        b["protocol"] = b.get("protocol") or "fail2ban"
    return bans


@app.get("/api/stats/countries")
def stats_countries(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    bad = "LOWER(country) NOT IN ('lan','unknown','invalid','nodb','attack','sentinel','local','internal','?')"
    return _query(
        f"SELECT country, SUM(hits) AS hits FROM ("
        f"  SELECT country, COUNT(*) AS hits FROM attacks WHERE {bad} GROUP BY country"
        f"  UNION ALL"
        f"  SELECT country, COUNT(*) AS hits FROM ban_history WHERE {bad} GROUP BY country"
        f") GROUP BY country ORDER BY hits DESC LIMIT 20"
    )


@app.get("/api/logs")
def get_logs(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return list(_log_buffer)[-limit:]


@app.get("/api/config/full")
def config_full(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    result = {}
    for section in c.sections():
        result[section] = dict(c.items(section))
    # [alerts] nabídnout v UI i když v conf souboru ještě není
    _a = result.setdefault("alerts", {})
    for k, v in {"enabled": "false", "ntfy_url": "", "telegram_token": "",
                 "telegram_chat": "", "slack_webhook": "", "discord_webhook": "",
                 "rocketchat_webhook": "", "smtp_host": "", "smtp_to": "",
                 "syslog_host": ""}.items():
        _a.setdefault(k, v)
    _in = result.setdefault("integrations", {})
    for k in ("abuseipdb_key", "virustotal_key", "shodan_key", "greynoise_key",
              "misp_url", "misp_key"):
        _in.setdefault(k, "")
    _si = result.setdefault("siem", {})
    for k, v in {"url": "", "index": "sentinel-attacks", "user": "", "password": ""}.items():
        _si.setdefault(k, v)
    _mq = result.setdefault("mqtt", {})
    for k, v in {"host": "", "port": "1883", "user": "", "password": "", "prefix": "sentinel"}.items():
        _mq.setdefault(k, v)
    result.setdefault("mikrotik", {}).setdefault("auto_block_threshold", "3")
    _au = result.setdefault("auth", {})
    for k in ("viewer_username", "viewer_password", "trust_proxy_header"):
        _au.setdefault(k, "")
    _au.setdefault("api_rate_limit", "0")
    result.setdefault("db", {}).setdefault("backup_rsync_target", "")
    _t = result.setdefault("threat", {})
    _t.setdefault("intel_enabled", "false")
    _t.setdefault("intel_autoblock", "false")
    return result


@app.post("/api/config/update")
async def config_update(request: Request, payload: dict = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    _audit(_client_ip(request), "config_update", ", ".join(payload.keys()))
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    for section, keys in payload.items():
        if not c.has_section(section):
            c.add_section(section)
        for key, value in keys.items():
            c.set(section, key, str(value))
    try:
        os.makedirs(os.path.dirname(conf.CONF_PATH), exist_ok=True)
        with open(conf.CONF_PATH, "w") as f:
            c.write(f)
        return {"ok": True, "note": "Restart service for changes to take effect."}
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


@app.get("/api/config/export")
def config_export(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    from fastapi.responses import FileResponse as FR
    if os.path.exists(conf.CONF_PATH):
        return FR(conf.CONF_PATH, media_type="text/plain",
                  filename="sentinel-alert.conf")
    return JSONResponse({"error": "config file not found"}, status_code=404)


@app.get("/api/status")
def system_status(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    import os as _os
    geoip_ok  = _os.path.exists(geoip.GEOIP_PATH)
    asn_ok    = _os.path.exists(geoip.ASN_PATH)
    db_size   = _os.path.getsize(DB_PATH) if _os.path.exists(DB_PATH) else 0
    counts    = {}
    try:
        conn = sqlite3.connect(DB_PATH)
        counts["attacks"]     = conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
        counts["bans"]        = conn.execute("SELECT COUNT(*) FROM ban_history").fetchone()[0]
        counts["devices"]     = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        counts["unknown_isp"] = conn.execute(
            "SELECT COUNT(*) FROM attacks WHERE isp='Unknown'"
            " UNION ALL SELECT COUNT(*) FROM ban_history WHERE isp='Unknown'"
        ).fetchall()
        counts["unknown_isp"] = sum(r[0] for r in counts["unknown_isp"])
        conn.close()
    except Exception:
        pass
    sentinel = bridge.get_status() if hasattr(bridge, "get_status") else {}
    conf_path_exists = _os.path.exists(conf.CONF_PATH)
    isp_cache_size = len(geoip._isp_cache)
    return {
        "geoip": {
            "city_db":  "ok" if geoip_ok  else "missing",
            "asn_db":   "ok" if asn_ok    else "missing",
            "isp_cache": isp_cache_size,
            "unknown_isp_records": counts.get("unknown_isp", 0),
        },
        "database": {
            "path":    DB_PATH,
            "size_kb": round(db_size / 1024, 1),
            "attacks": counts.get("attacks", 0),
            "bans":    counts.get("bans", 0),
            "devices": counts.get("devices", 0),
        },
        "modules": {
            "scanner":         conf.SCANNER_ENABLED,
            "security_center": conf.FSC_ENABLED,
            "sniproxy":        bool(conf.PROXY_SERVER),
            "blocklist":       bool(conf.BLOCKLIST_FILE),
            "sentinel":        bool(conf.SENTINEL_URL),
        },
        "config_file": {
            "path":   conf.CONF_PATH,
            "exists": conf_path_exists,
        },
        "sentinel": sentinel,
    }


# Demo IPs for visual testing (real public ranges, geo-resolvable).
DEMO_IPS = [
    "1.1.1.1", "8.8.8.8", "77.88.8.8", "114.114.114.114",
    "200.160.2.3", "196.10.10.10", "210.7.32.5", "203.0.113.45",
    "185.220.101.1", "45.155.205.233",
]


@app.post("/api/webhook/{token}")
async def webhook_receive(token: str, payload: dict = Body(...)):
    """Příjem externích eventů (jiné nástroje/skripty). Autorizace API tokenem.
    Očekává: {level?, source?, msg, ip?, protocol?} → log event + volitelně globus."""
    if not conf.AUTH_API_TOKEN or not hmac.compare_digest(token, conf.AUTH_API_TOKEN):
        return JSONResponse({"error": "unauthorized"}, 401)
    msg = str(payload.get("msg", "")).strip()[:300]
    if not msg:
        return JSONResponse({"ok": False, "error": "msg required"}, status_code=400)
    ip = str(payload.get("ip", "")).strip()
    ev = {
        "type": "log",
        "level": str(payload.get("level", "info"))[:12],
        "source": ("wh:" + str(payload.get("source", "webhook"))[:24]),
        "ts": datetime.now().isoformat(),
        "msg": msg,
    }
    try:
        _broadcast_queue.put_nowait(ev)
    except asyncio.QueueFull:
        pass
    # Volitelně vykresli na globusu jako útok, pokud přišla veřejná IP
    if ip and _is_public_ip(ip):
        lat, lon, country, isp = geoip.lookup(ip)
        atk = {"type": "attack", "ts": ev["ts"], "src_ip": ip,
               "dst_port": int(payload.get("port", 0) or 0),
               "protocol": str(payload.get("protocol", "webhook"))[:12],
               "country": country, "lat": lat, "lon": lon, "isp": isp,
               "source": "webhook"}
        try:
            _broadcast_queue.put_nowait(atk)
        except asyncio.QueueFull:
            pass
    return {"ok": True}


@app.post("/api/demo/attack")
async def demo_attack(request: Request, count: int = 5):
    """Inject N random demo attacks (for visual testing)."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    out = []
    conn = sqlite3.connect(DB_PATH)
    try:
        for _ in range(max(1, min(count, 20))):
            ip = random.choice(DEMO_IPS)
            port = random.choice([22, 80, 443, 3389, 2222, 8080])
            if port in (22, 2222):
                proto = "ssh"
            elif port == 443:
                proto = "https"
            else:
                proto = "http"
            lat, lon, country, isp = geoip.lookup(ip)
            ts = datetime.now().isoformat()
            conn.execute(
                "INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, "
                "country, lat, lon, isp) VALUES (?,?,?,?,?,?,?,?,?)",
                (ts, ip, port, proto, "demo", country, lat, lon, isp),
            )
            ev = {"ts": ts, "src_ip": ip, "dst_port": port, "protocol": proto,
                  "country": country, "lat": lat, "lon": lon, "isp": isp}
            out.append(ev)
            try:
                _broadcast_queue.put_nowait({"type": "attack", **ev})
                _broadcast_queue.put_nowait({
                    "type": "log", "level": "attack", "source": "demo",
                    "ts": ts, "msg": f"DEMO {proto.upper()} :{port} from {ip} ({country})"})
            except asyncio.QueueFull:
                pass
        # Inject 2 demo fail2ban bans
        for _ in range(2):
            ip = random.choice(DEMO_IPS)
            lat, lon, country, isp = geoip.lookup(ip)
            ts = datetime.now().isoformat()
            conn.execute(
                "INSERT INTO ban_history (ip, country, lat, lon, isp, timestamp) VALUES (?,?,?,?,?,?)",
                (ip, country, lat, lon, isp, ts),
            )
            ban_ev = {"type": "ban", "src_ip": ip, "dst_port": 22, "protocol": "fail2ban",
                      "ts": ts, "country": country, "lat": lat, "lon": lon, "isp": isp}
            try:
                _broadcast_queue.put_nowait(ban_ev)
                _broadcast_queue.put_nowait({
                    "type": "log", "level": "attack", "source": "demo",
                    "ts": ts, "msg": f"DEMO FAIL2BAN :22 from {ip} ({country})"})
            except asyncio.QueueFull:
                pass
        conn.commit()
    finally:
        conn.close()
    return {"injected": len(out), "events": out}


@app.get("/api/topo-data")
def get_topo_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        import json
        with open(os.path.join(conf.DATA_DIR, "topo.json")) as f:
            return json.load(f)
    except:
        return {"nodes": [], "links": []}


@app.post("/api/topo-data")
async def save_topo_data(request: Request, data: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        import json
        os.makedirs(conf.DATA_DIR, exist_ok=True)
        with open(os.path.join(conf.DATA_DIR, "topo.json"), "w") as f:
            json.dump(data, f, indent=2)
        return {"ok": True}
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


@app.get("/api/blocklist")
def get_blocklist(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"entries": blocklist.get(), "stats": blocklist.stats()}


@app.get("/api/report/data")
def report_data(request: Request):
    """Aggregate all data needed for PDF report generation."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    from datetime import timedelta
    since_24h = (datetime.now() - timedelta(hours=24)).isoformat()
    attacks_24h = _query(
        "SELECT ts, src_ip, dst_port, protocol, country, isp FROM attacks "
        "WHERE ts >= ? ORDER BY ts DESC LIMIT 500", (since_24h,)
    )
    bans_24h = _query(
        "SELECT ip AS src_ip, country, isp, timestamp AS ts, protocol FROM ban_history "
        "WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT 200", (since_24h,)
    )
    for b in bans_24h:
        b["dst_port"] = 443 if b.get("protocol") == "https" else 22
        b["protocol"] = b.get("protocol") or "fail2ban"
    countries = _query(
        "SELECT country, COUNT(*) AS hits FROM attacks "
        "WHERE ts >= ? AND country NOT IN ('LAN','Unknown','Invalid','NoDB') "
        "GROUP BY country ORDER BY hits DESC LIMIT 20", (since_24h,)
    )
    devices = _query(
        "SELECT mac, ip, hostname, vendor, is_online, last_seen, ports FROM devices "
        "ORDER BY is_online DESC, last_seen DESC"
    )
    return {
        "generated_at": datetime.now().isoformat(),
        "attacks_24h":  attacks_24h,
        "bans_24h":     bans_24h,
        "countries":    countries,
        "devices":      devices,
        "proxy":        proxy_monitor.data_store if conf.PROXY_SERVER else {},
        "fsc":          fsc.data_store      if conf.FSC_ENABLED else {},
        "logs":         list(_log_buffer)[-100:],
        "proxy_attacks_24h": list(_proxy_attack_history),
    }


_NET_SETTINGS_FILE = os.path.join(conf.DATA_DIR, "net_settings.json")


def _load_net_settings() -> dict:
    try:
        import json
        with open(_NET_SETTINGS_FILE) as f:
            return json.load(f)
    except Exception:
        return {"notifications": {}}


def _save_net_settings(data: dict):
    import json
    os.makedirs(conf.DATA_DIR, exist_ok=True)
    with open(_NET_SETTINGS_FILE, "w") as f:
        json.dump(data, f, indent=2)


@app.get("/api/network/settings")
def net_settings_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _load_net_settings()


@app.post("/api/network/settings")
async def net_settings_post(request: Request, payload: dict = Body(...)):
    """Update device settings for a host MAC.
    Body: { mac, notify_connect, notify_disconnect, notify_new, type, parent_mac, parent_port }
    """
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    mac = payload.get("mac", "").lower()
    if not mac:
        return JSONResponse({"error": "mac required"}, status_code=400)
    data = _load_net_settings()
    devices = data.setdefault("devices", {})
    existing = devices.get(mac, {})
    devices[mac] = {
        "hostname":          payload.get("hostname",          existing.get("hostname",          "")),
        "notify_connect":    bool(payload.get("notify_connect",    existing.get("notify_connect",    True))),
        "notify_disconnect": bool(payload.get("notify_disconnect", existing.get("notify_disconnect", True))),
        "notify_new":        bool(payload.get("notify_new",        existing.get("notify_new",        True))),
        "type":              payload.get("type",            existing.get("type",            "")),
        "parent_mac":        payload.get("parent_mac",      existing.get("parent_mac",      "")),
        "parent_port":       payload.get("parent_port",     existing.get("parent_port",     "")),
        "connection_type":   payload.get("connection_type", existing.get("connection_type", "ethernet")),
        "visualize":         bool(payload.get("visualize",   existing.get("visualize",   False))),
        "is_isp":            bool(payload.get("is_isp",      existing.get("is_isp",      False))),
    }
    _save_net_settings(data)
    return {"ok": True, "mac": mac, **devices[mac]}


@app.post("/api/virtual-switch")
async def virtual_switch_post(request: Request, payload: dict = Body(...)):
    """Create or update a virtual switch. Body: { id?, hostname, ports }"""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import time as _time
    data = _load_net_settings()
    switches = data.setdefault("virtual_switches", [])
    sw_id = payload.get("id") or f"vsw-{int(_time.time())}"
    sw = {
        "id": sw_id,
        "hostname": str(payload.get("hostname", "switch")),
        "ports": int(payload.get("ports", 8)),
        "parent_mac": str(payload.get("parent_mac", "")),
    }
    idx = next((i for i, s in enumerate(switches) if s["id"] == sw_id), None)
    if idx is not None:
        switches[idx] = sw
    else:
        switches.append(sw)
    _save_net_settings(data)
    return {"ok": True, "switch": sw}


@app.delete("/api/virtual-switch/{sw_id}")
async def virtual_switch_delete(request: Request, sw_id: str):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    data = _load_net_settings()
    data["virtual_switches"] = [s for s in data.get("virtual_switches", []) if s["id"] != sw_id]
    _save_net_settings(data)
    return {"ok": True}


@app.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    # Prava se urcuji pri PRIPOJENI. Po prihlaseni ci odhlaseni se frontend
    # pripoji znovu, aby se urcila nove.
    prihlasen = _token_role(ws.cookies.get(_AUTH_COOKIE)) is not None
    if not prihlasen:
        # Verejny globus zrusen: bez prihlaseni se spojeni neprijme.
        await ws.close(code=4401)
        return
    await ws.accept()
    _clients.add(ws)
    if prihlasen:
        _clients_auth.add(ws)
    try:
        recent = _query(
            "SELECT id, ts, src_ip, dst_port, protocol, country, lat, lon, isp "
            "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours') ORDER BY id DESC LIMIT 500"
        )
        bans = _query(
            "SELECT ip AS src_ip, country, lat, lon, isp, timestamp AS ts, protocol "
            "FROM ban_history WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours') "
            "ORDER BY timestamp DESC LIMIT 500"
        )
        for b in bans:
            b["dst_port"] = 443 if b.get("protocol") == "https" else 22
            b["protocol"] = b.get("protocol") or "fail2ban"
        snimek = {"type": "snapshot",
                  "attacks": list(reversed(recent)),
                  "bans": list(reversed(bans)),
                  "proxy_attacks": [],
                  "logs": []}
        if prihlasen:
            # Logy a statistiky proxy jen prihlasenym — neprihlaseny vidi
            # globus, nic vic.
            snimek["proxy_attacks"] = list(_proxy_attack_history)
            snimek["logs"] = list(_log_buffer)
        await ws.send_json(snimek)
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        _clients.discard(ws)
        _clients_auth.discard(ws)


_DB_TABLES = {
    "attacks":      ("id",       ["id","ts","src_ip","dst_port","protocol","country","isp","lat","lon"]),
    "ban_history":  ("rowid",    ["rowid","ip","country","isp","timestamp","lat","lon","protocol"]),
    "devices":      ("mac",      ["mac","ip","hostname","vendor","first_seen","last_seen","is_online"]),
    "active_users": ("username", ["username","ip","node","cluster","country","isp","timestamp"]),
    "audit_log":    ("id",       ["id","ts","ip","action","detail"]),
}

@app.get("/api/db/{table}")
def db_table(table: str, request: Request, limit: int = 500, offset: int = 0,
             q: str = "", sort_col: str = "", sort_dir: str = "desc"):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    pk, cols = _DB_TABLES[table]
    col_list = ", ".join(cols)
    where = ""
    params: list = []
    if q:
        text_cols = [c for c in cols if c not in ("lat","lon","is_online","dst_port","id","rowid")]
        where = "WHERE " + " OR ".join(f"{c} LIKE ?" for c in text_cols)
        params = [f"%{q}%" for _ in text_cols]
    if sort_col and sort_col in cols:
        direction = "ASC" if sort_dir.lower() == "asc" else "DESC"
        order = f"ORDER BY {sort_col} {direction}"
    else:
        order = f"ORDER BY {pk} DESC"
    rows = _query(
        f"SELECT {col_list} FROM {table} {where} {order} LIMIT ? OFFSET ?",
        (*params, limit, offset)
    )
    total = _query(f"SELECT COUNT(*) AS n FROM {table} {where}", params)[0]["n"]
    return {"columns": cols, "rows": rows, "total": total, "pk": pk}


@app.delete("/api/db/{table}")
async def db_delete(table: str, request: Request, ids: list = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    pk, _ = _DB_TABLES[table]
    if not ids:
        return {"deleted": 0}
    placeholders = ",".join("?" * len(ids))
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(f"DELETE FROM {table} WHERE {pk} IN ({placeholders})", ids)
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    return {"deleted": deleted}


@app.post("/api/db/{table}/restore")
async def db_restore(table: str, request: Request, rows: list = Body(...)):
    """Undo mazání — vloží zpět dříve smazané řádky (jen povolené sloupce)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    _, cols = _DB_TABLES[table]
    insert_cols = [c for c in cols if c not in ("rowid",)]
    if not rows:
        return {"restored": 0}
    conn = sqlite3.connect(DB_PATH)
    restored = 0
    try:
        ph = ",".join("?" * len(insert_cols))
        for row in rows:
            if not isinstance(row, dict):
                continue
            vals = [row.get(c) for c in insert_cols]
            conn.execute(
                f"INSERT OR IGNORE INTO {table} ({','.join(insert_cols)}) VALUES ({ph})", vals)
            restored += 1
        conn.commit()
    except Exception as e:
        return JSONResponse({"restored": 0, "error": str(e)[:120]}, status_code=500)
    finally:
        conn.close()
    _audit(_client_ip(request), "db_restore", f"{table} × {restored}")
    return {"restored": restored}


# Security Center vraci inventar hostu — OS, jadro, otevrene problemy a porty,
# stav firewallu. Dokud sken spoustel systemd casovac bez prihlaseni, musely
# tyhle cesty zustat otevrene; od [security_center] scan_interval_minutes si
# sken plánuje aplikace sama, takze uz to neni potreba.
@app.get("/api/fsc/data")
def fsc_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return fsc.data_store


@app.post("/api/fsc/scan")
def fsc_scan(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    import threading as _threading
    if not fsc.data_store["system"]["scan_in_progress"]:
        _threading.Thread(target=fsc.run_full_scan, daemon=True).start()
    return {"status": "started"}


@app.get("/api/fsc/hosts")
def fsc_hosts(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"hosts": fsc.get_all_hosts_with_status()}


@app.post("/api/fsc/hosts/toggle")
async def fsc_hosts_toggle(request: Request, payload: dict = Body(...)):
    # Meni stav, ne jen cte — proto bez read-only tokenu.
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    ip = payload.get("ip", "")
    if not ip:
        return JSONResponse({"error": "ip required"}, status_code=400)
    enabled = fsc.toggle_host(ip)
    return {"ip": ip, "enabled": enabled}


@app.get("/api/sniproxy/data")
def sniproxy_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return proxy_monitor.data_store


@app.get("/api/sniproxy/debug")
def sniproxy_debug(request: Request):
    """Diagnostic: run SSH now, return raw lines + regex match info."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    lines = proxy_monitor._fetch_lines(20)
    if lines is None:
        return {"ok": False, "error": proxy_monitor.data_store.get("last_error", "SSH failed"), "lines": []}
    sample = []
    for line in lines[:10]:
        m = proxy_monitor._PATTERN.search(line)
        sample.append({"line": line, "matched": bool(m)})
    return {
        "ok": True,
        "fetched": len(lines),
        "matched": sum(1 for l in lines if proxy_monitor._PATTERN.search(l)),
        "server": proxy_monitor._server,
        "ssh_user": proxy_monitor._ssh_user,
        "ssh_key": proxy_monitor._ssh_key,
        "log_files": proxy_monitor._log_files,
        "sample": sample,
    }


@app.post("/api/sniproxy/ban")
async def sniproxy_ban(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import time as _time
    payload.setdefault("time", _time.strftime("%d.%m.%Y %H:%M:%S"))
    proxy_monitor.add_ban(payload)
    return {"ok": True}


# ── MikroTik ─────────────────────────────────────────────────────────────────

@app.get("/api/mikrotik/data")
def mikrotik_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return mikrotik.data_store


@app.get("/api/mikrotik/blocked")
def mikrotik_blocked(request: Request):
    """Adresy na seznamu blocked_ips s casem pridani.

    UI z toho u utocnika ukaze, ze uz je zablokovany — a hlavne jestli
    utoci i PO zablokovani. To znamena, ze blokace na routeru neucinkuje.
    """
    if not (_has_service_token(request) or _is_authed(request)):
        return JSONResponse({"error": "unauthorized"}, 401)
    out = {}
    for e in list(mikrotik.data_store.get("lists") or []):
        if e.get("list") != "blocked_ips" or not e.get("address"):
            continue
        out[e["address"]] = {"since": e.get("creation_time", ""),
                             "comment": e.get("comment", ""),
                             "timeout": e.get("timeout", "")}
    return {"ips": out, "count": len(out),
            "connected": bool(mikrotik.data_store.get("connected"))}


@app.post("/api/mikrotik/block-batch")
async def mikrotik_block_batch(request: Request, payload: dict = Body(...)):
    """Hromadná blokace více IP jedním SSH voláním."""
    # Zapis na firewall: jen admin (driv stacilo jakekoli prihlaseni).
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not conf.MIKROTIK_HOST:
        return JSONResponse({"ok": False, "error": "MikroTik není nakonfigurován"}, status_code=400)
    ips = [str(i).strip() for i in payload.get("ips", []) if _is_public_ip(str(i).strip())][:200]
    vynechane = [i for i in ips if _auto_block_ignored(i)]
    ips = [i for i in ips if i not in vynechane]
    if not ips:
        return JSONResponse({"ok": False, "error": "no valid ips"}, status_code=400)
    timeout = str(payload.get("timeout", "1w"))
    n, err = await asyncio.to_thread(mikrotik.block_ips_batch, ips, "sentinel-bulk", timeout)
    if n:
        _audit(_client_ip(request), "mikrotik_block_batch", f"{n} IP")
    return {"ok": bool(n), "blocked": n, "error": err, "whitelisted": vynechane}


@app.post("/api/mikrotik/block")
async def mikrotik_block(request: Request, payload: dict = Body(...)):
    service = _has_service_token(request)
    if not (service or _is_authed(request, allow_token=False, require_admin=True)):
        return JSONResponse({"error": "unauthorized"}, 401)
    ip      = (payload.get("ip") or "").strip()
    if service and not _is_public_ip(ip):
        return JSONResponse({"ok": False, "error": "only public addresses"}, status_code=400)
    comment = (payload.get("comment") or "sentinel").strip()
    timeout = (payload.get("timeout") or "1w").strip()
    if not ip:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    _audit("service:sentinel" if service else _client_ip(request), "mikrotik_block", f"{ip} {timeout}")
    ok, err = mikrotik.block_ip(ip, comment, timeout)
    if ok:
        asyncio.run_coroutine_threadsafe(
            _notify_block(ip, comment, timeout), _loop
        )
    return {"ok": ok, "error": err if not ok else ""}


async def _notify_block(ip: str, comment: str, timeout: str):
    """Send block event to Sentinel bridge + broadcast to WS clients."""
    # Look up attacker info from DB
    rows = _query(
        "SELECT country, isp, lat, lon, protocol, dst_port, ts FROM attacks "
        "WHERE src_ip = ? ORDER BY ts DESC LIMIT 1", (ip,)
    )
    info = rows[0] if rows else {}
    ev = {
        "type":     "log",
        "level":    "warn",
        "source":   "mikrotik",
        "ts":       datetime.now(timezone.utc).isoformat(),
        "msg":      f"BLOCKED {ip} on MikroTik ({comment}, {timeout or 'permanent'})"
                    + (f" — {info.get('country','')} {info.get('isp','')}" if info else ""),
        "ip":       ip,
        "comment":  comment,
        "timeout":  timeout,
        "country":  info.get("country", ""),
        "isp":      info.get("isp", ""),
        "lat":      info.get("lat", 0),
        "lon":      info.get("lon", 0),
        "protocol": info.get("protocol", ""),
        "dst_port": info.get("dst_port", 0),
        "attacker_last_seen": info.get("ts", ""),
    }
    try:
        _broadcast_queue.put_nowait(ev)
    except asyncio.QueueFull:
        pass
    await bridge.forward(ev)


@app.post("/api/mikrotik/unblock")
async def mikrotik_unblock(request: Request, payload: dict = Body(...)):
    service = _has_service_token(request)
    if not (service or _is_authed(request, allow_token=False, require_admin=True)):
        return JSONResponse({"error": "unauthorized"}, 401)
    ip = (payload.get("ip") or "").strip()
    if not ip:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    _audit("service:sentinel" if service else _client_ip(request), "mikrotik_unblock", ip)
    ok, err = mikrotik.unblock_ip(ip)
    return {"ok": ok, "error": err if not ok else ""}


@app.post("/api/mikrotik/rule/toggle")
async def mikrotik_rule_toggle(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    rule_type = (payload.get("type") or "").strip()
    index     = payload.get("index")
    enable    = bool(payload.get("enable", True))
    if rule_type not in ("filter", "nat") or index is None:
        return JSONResponse({"ok": False, "error": "type and index required"}, status_code=400)
    ok, err = mikrotik.toggle_rule(rule_type, int(index), enable)
    return {"ok": ok, "error": err if not ok else ""}


# ── PiHole ───────────────────────────────────────────────────────────────────

# ── Trends + scheduled reports ────────────────────────────────────────────────
REPORTS_DIR = os.path.join(conf.DATA_DIR, "reports")


@app.get("/api/export/{table}")
def export_table(table: str, request: Request, fmt: str = "csv", ip: str = ""):
    """Export attacks/ban_history/devices do CSV/JSON. `ip` filtruje útoky dané IP."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    _, cols = _DB_TABLES[table]
    ip_col = {"attacks": "src_ip", "ban_history": "ip"}.get(table)
    where, params = "", []
    if ip and ip_col:
        where = f" WHERE {ip_col} = ?"
        params = [ip]
    rows = _query(f"SELECT {', '.join(cols)} FROM {table}{where} LIMIT 50000", params)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"{table}{'-' + ip if ip else ''}-{stamp}"
    if fmt == "json":
        return Response(
            _json_mod.dumps(rows, indent=1, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{base}.json"'})
    if fmt == "cef" and table in ("attacks", "ban_history"):
        # ArcSight CEF pro SIEM (Splunk/QRadar/ArcSight)
        lines = []
        for r in rows:
            sip = r.get("src_ip") or r.get("ip", "")
            proto = (r.get("protocol") or "attack").upper()
            lines.append(
                f"CEF:0|Sentinel|Alert|1.0|{proto}|Honeypot {proto} attack|5|"
                f"src={sip} dpt={r.get('dst_port', 0)} "
                f"cs1Label=Country cs1={r.get('country', '')} "
                f"cs2Label=ISP cs2={r.get('isp', '')} rt={r.get('ts') or r.get('timestamp', '')}")
        return Response(
            "\n".join(lines) + "\n", media_type="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{base}.cef"'})
    # CSV
    import csv, io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    return Response(
        buf.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{base}.csv"'})


BACKUP_DIR = conf.BACKUP_DIR or os.path.join(conf.DATA_DIR, "backups")


def _make_db_backup() -> str:
    """Konzistentní SQLite .backup do BACKUP_DIR. Vrací cestu k souboru."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"alerts-{stamp}.db")
    src = sqlite3.connect(DB_PATH)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return dest


@app.get("/api/backup")
def backup_download(request: Request):
    """Vytvoří a stáhne konzistentní zálohu DB (SQLite .backup)."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    path = _make_db_backup()
    _audit(_client_ip(request), "db_backup", os.path.basename(path))
    return FileResponse(path, media_type="application/octet-stream",
                        filename=os.path.basename(path))


@app.get("/metrics")
def metrics(request: Request):
    """Prometheus expozice — text/plain, bez auth (typicky za reverse proxy)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    def _cnt(sql, p=()):
        r = _query(sql, p)
        return r[0]["n"] if r else 0

    lines = [
        "# HELP sentinel_uptime_seconds Process uptime.",
        "# TYPE sentinel_uptime_seconds gauge",
        f"sentinel_uptime_seconds {int(time.time() - _START_TIME)}",
        "# HELP sentinel_attacks_total Attacks recorded, by vector.",
        "# TYPE sentinel_attacks_total counter",
    ]
    for row in _query(
            "SELECT COALESCE(protocol,'unknown') AS p, COUNT(*) AS n FROM attacks GROUP BY p"):
        proto = str(row["p"]).replace('"', "").replace("\\", "")
        lines.append(f'sentinel_attacks_total{{vector="{proto}"}} {row["n"]}')

    today = _cnt("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','start of day')")
    last1h = _cnt("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 hour')")
    dev = _query("SELECT COUNT(*) AS total, COALESCE(SUM(is_online),0) AS online FROM devices")
    devrow = dev[0] if dev else {"total": 0, "online": 0}
    ph = pihole.data_store.get("instances", {})
    ph_conn = sum(1 for i in ph.values() if i.get("connected"))
    primary = next((i for i in ph.values() if i.get("primary") and i.get("connected")),
                   next((i for i in ph.values() if i.get("connected")), None))
    ph_pct = (primary or {}).get("stats", {}).get("percent_blocked", 0) or 0

    lines += [
        "# HELP sentinel_attacks_today Attacks since local midnight.",
        "# TYPE sentinel_attacks_today gauge",
        f"sentinel_attacks_today {today}",
        "# HELP sentinel_attacks_last_hour Attacks in the last hour.",
        "# TYPE sentinel_attacks_last_hour gauge",
        f"sentinel_attacks_last_hour {last1h}",
        "# HELP sentinel_devices Devices by online state.",
        "# TYPE sentinel_devices gauge",
        f'sentinel_devices{{state="online"}} {devrow["online"]}',
        f'sentinel_devices{{state="total"}} {devrow["total"]}',
        "# HELP sentinel_pihole_instances_connected Connected PiHole instances.",
        "# TYPE sentinel_pihole_instances_connected gauge",
        f"sentinel_pihole_instances_connected {ph_conn}",
        "# HELP sentinel_pihole_block_percent Primary PiHole block %.",
        "# TYPE sentinel_pihole_block_percent gauge",
        f"sentinel_pihole_block_percent {ph_pct}",
        "# HELP sentinel_ws_clients Connected WebSocket clients.",
        "# TYPE sentinel_ws_clients gauge",
        f"sentinel_ws_clients {len(_clients)}",
    ]
    return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.get("/api/stats/summary")
def stats_summary(request: Request):
    """Přehledový pruh — dnes vs. včera, top vektor, zařízení, hot country."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    def _cnt(sql, p=()):
        r = _query(sql, p)
        return r[0]["n"] if r else 0

    today = _cnt("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','start of day')")
    yday = _cnt("SELECT COUNT(*) AS n FROM attacks "
                "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','start of day','-1 day') "
                "AND ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime','start of day')")
    last1h = _cnt("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 hour')")
    top_vec = _query(
        "SELECT COALESCE(protocol,'?') AS p, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day') GROUP BY p ORDER BY n DESC LIMIT 1")
    hot = _query(
        "SELECT country, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 hour') AND country NOT IN ('','LAN','Unknown','?') "
        "GROUP BY country ORDER BY n DESC LIMIT 1")
    dev = _query("SELECT COUNT(*) AS total, COALESCE(SUM(is_online),0) AS online FROM devices")
    devrow = dev[0] if dev else {"total": 0, "online": 0}
    ph = pihole.data_store.get("instances", {})
    primary = next((i for i in ph.values() if i.get("primary") and i.get("connected")),
                   next((i for i in ph.values() if i.get("connected")), None))
    pct = primary.get("stats", {}).get("percent_blocked") if primary else None
    return {
        "attacks_today": today,
        "attacks_yesterday": yday,
        "attacks_last_hour": last1h,
        "top_vector": (top_vec[0]["p"] if top_vec else None),
        "top_vector_n": (top_vec[0]["n"] if top_vec else 0),
        "hot_country": (hot[0]["country"] if hot else None),
        "hot_country_n": (hot[0]["n"] if hot else 0),
        "devices_online": devrow["online"],
        "devices_total": devrow["total"],
        "pihole_block_pct": pct,
    }


@app.get("/api/threatintel/status")
def threatintel_status(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return threatintel.stats()


@app.get("/api/fail2ban/jails")
async def fail2ban_jails(request: Request):
    """Fail2ban jaily napříč monitorovanými hosty (SSH). Vyžaduje auth."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    hosts = collector.discover_hosts()
    results = await asyncio.gather(
        *(asyncio.to_thread(collector.fail2ban_jails, h) for h in hosts))
    total = sum(j["banned_count"] for r in results if r.get("ok") for j in r["jails"])
    return {"hosts": list(results), "total_banned": total}


@app.post("/api/fail2ban/unban")
async def fail2ban_unban(request: Request, payload: dict = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    host = str(payload.get("host", "")).strip()
    jail = str(payload.get("jail", "")).strip()
    ip = str(payload.get("ip", "")).strip()
    if not (host and jail and ip):
        return JSONResponse({"ok": False, "error": "host, jail, ip required"}, status_code=400)
    ok, out = await asyncio.to_thread(collector.fail2ban_unban, host, jail, ip)
    if ok:
        _audit(_client_ip(request), "fail2ban_unban", f"{host}/{jail}/{ip}")
    return {"ok": ok, "error": "" if ok else out}


@app.get("/api/geoblock/preview")
def geoblock_preview(request: Request, countries: str = "", days: int = 7):
    """Kolik útočících IP/útoků by pokryl blok vybraných zemí (z DB)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    codes = [c.strip() for c in countries.split(",") if c.strip()]
    if not codes:
        # nabídni top země jako kandidáty
        top = _query(
            "SELECT country, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM attacks "
            "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND country NOT IN ('','LAN','Unknown','?') "
            "GROUP BY country ORDER BY n DESC LIMIT 15", (f"-{days} day",))
        return {"countries": [], "top": top}
    ph = ",".join("?" * len(codes))
    rows = _query(
        f"SELECT COUNT(DISTINCT src_ip) AS ips, COUNT(*) AS attacks FROM attacks "
        f"WHERE country IN ({ph}) AND ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != ''",
        (*codes, f"-{days} day"))
    r = rows[0] if rows else {"ips": 0, "attacks": 0}
    return {"countries": codes, "ips": r["ips"], "attacks": r["attacks"]}


@app.post("/api/geoblock/apply")
async def geoblock_apply(request: Request, payload: dict = Body(...)):
    """Zablokuje na MikroTiku útočící IP z vybraných zemí (jen HOME)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not conf.MIKROTIK_HOST:
        return JSONResponse({"ok": False, "error": "MikroTik není nakonfigurován"}, status_code=400)
    codes = [str(c).strip() for c in payload.get("countries", []) if str(c).strip()]
    if not codes:
        return JSONResponse({"ok": False, "error": "countries required"}, status_code=400)
    days = int(payload.get("days", 7))
    limit = max(1, min(int(payload.get("limit", 200)), 500))
    ph = ",".join("?" * len(codes))
    rows = _query(
        f"SELECT DISTINCT src_ip FROM attacks WHERE country IN ({ph}) "
        f"AND ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != '' LIMIT ?",
        (*codes, f"-{days} day", limit))
    ips = [r["src_ip"] for r in rows if _is_public_ip(r["src_ip"])]
    n, err = await asyncio.to_thread(
        mikrotik.block_ips_batch, ips, f"geo:{'+'.join(codes)}", "4w")
    if n:
        _audit(_client_ip(request), "geoblock_apply", f"{'+'.join(codes)} → {n} IP")
    return {"ok": bool(n), "blocked": n, "error": err}


@app.get("/api/ip/{ip}/enrich")
async def ip_enrich(request: Request, ip: str):
    """Externí lookup (AbuseIPDB/VirusTotal/Shodan/GreyNoise) — jen nakonfigurované."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return await asyncio.to_thread(intel_ext.enrich_all, ip)


@app.get("/feed.xml")
def rss_feed(request: Request):
    """RSS 2.0 feed posledních útoků."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    rows = _query(
        "SELECT ts, src_ip, protocol, country, isp, dst_port FROM attacks "
        "ORDER BY ts DESC LIMIT 40")

    def _esc(v):
        return (str(v).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))
    items = []
    for r in rows:
        title = f"{(r['protocol'] or '?').upper()} attack from {r['src_ip']} ({r['country']})"
        desc = f"port {r['dst_port']} · {r['isp']}"
        items.append(
            f"<item><title>{_esc(title)}</title>"
            f"<description>{_esc(desc)}</description>"
            f"<guid isPermaLink=\"false\">{_esc(r['src_ip'])}-{_esc(r['ts'])}</guid>"
            f"<pubDate>{_esc(r['ts'])}</pubDate></item>")
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>'
           '<title>Sentinel-Alert — attacks</title>'
           '<description>Recent honeypot/fail2ban attacks</description>'
           '<link>/</link>' + "".join(items) + "</channel></rss>")
    return Response(xml, media_type="application/rss+xml")


@app.get("/alertmanager-rules.yml")
def alertmanager_rules(request: Request):
    """Prometheus alerting pravidla pro /metrics (import do Alertmanageru)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    rules = """groups:
  - name: sentinel-alert
    rules:
      - alert: SentinelAttackSpike
        expr: sentinel_attacks_last_hour > 500
        for: 5m
        labels: { severity: warning }
        annotations:
          summary: "Sentinel: attack spike ({{ $value }} in last hour)"
      - alert: SentinelDeviceOffline
        expr: sentinel_devices{state="online"} / sentinel_devices{state="total"} < 0.5
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "Sentinel: over half of LAN devices offline"
      - alert: SentinelPiholeDown
        expr: sentinel_pihole_instances_connected == 0
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "Sentinel: no PiHole instance connected"
      - alert: SentinelDown
        expr: up{job="sentinel-alert"} == 0
        for: 2m
        labels: { severity: critical }
        annotations:
          summary: "Sentinel-Alert scrape target down"
"""
    return Response(rules, media_type="text/yaml",
                    headers={"Content-Disposition": 'attachment; filename="alertmanager-rules.yml"'})


@app.get("/api/playbooks")
def playbooks_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return playbooks.load_rules()


@app.post("/api/playbooks")
def playbooks_save(request: Request, payload: list = Body(...)):
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not isinstance(payload, list):
        return JSONResponse({"ok": False, "error": "expected list"}, status_code=400)
    playbooks.save_rules(payload)
    _audit(_client_ip(request), "playbooks_save", f"{len(payload)} rules")
    return {"ok": True, "count": len(payload)}


@app.get("/api/analytics/graph")
def analytics_graph(request: Request, days: int = 7, limit: int = 40):
    """Graf vztahů útočníků: uzly IP/ISP/země, hrany IP→ISP→země.
    Odhalí koordinované kampaně (víc IP pod jedním ISP/zemí)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    limit = max(1, min(limit, 100))
    rows = _query(
        "SELECT src_ip, isp, country, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != '' "
        "GROUP BY src_ip ORDER BY n DESC LIMIT ?", (f"-{days} day", limit))
    nodes, links, seen = [], [], {}

    def _node(nid, label, group, val):
        if nid not in seen:
            seen[nid] = len(nodes)
            nodes.append({"id": nid, "label": label, "group": group, "val": val})
        else:
            nodes[seen[nid]]["val"] += val

    for r in rows:
        ip, isp, country = r["src_ip"], (r["isp"] or "?"), (r["country"] or "?")
        _node("ip:" + ip, ip, "ip", r["n"])
        _node("isp:" + isp, isp[:30], "isp", r["n"])
        _node("cc:" + country, country, "country", r["n"])
        links.append({"source": "ip:" + ip, "target": "isp:" + isp})
        links.append({"source": "isp:" + isp, "target": "cc:" + country})
    # dedup hran
    uniq = {(l["source"], l["target"]): l for l in links}
    return {"nodes": nodes, "links": list(uniq.values())}


@app.post("/api/reports/generate-pdf")
def report_generate_pdf(request: Request):
    """Vygeneruje PDF report z HTML přes headless Chromium (pokud dostupný)."""
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import shutil
    import subprocess
    import tempfile
    chromium = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    if not chromium:
        return JSONResponse({"ok": False, "error": "Chromium není nainstalován"}, status_code=501)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d")
    html_path = os.path.join(tempfile.gettempdir(), f"sentinel-report-{stamp}.html")
    pdf_path = os.path.join(REPORTS_DIR, f"report-{stamp}.pdf")
    with open(html_path, "w") as f:
        f.write(_generate_report_html())
    try:
        subprocess.run(
            [chromium, "--headless", "--no-sandbox", "--disable-gpu",
             f"--print-to-pdf={pdf_path}", "--no-pdf-header-footer",
             "file://" + html_path],
            timeout=60, check=True, capture_output=True)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)[:120]}, status_code=500)
    finally:
        try:
            os.remove(html_path)
        except OSError:
            pass
    _audit(_client_ip(request), "report_pdf", os.path.basename(pdf_path))
    return {"ok": True, "name": os.path.basename(pdf_path)}


@app.get("/api/analytics/anomaly")
def analytics_anomaly(request: Request):
    """Statistická anomálie: z-score posledních 10 min vůči hodinovému baseline (7 dní)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    recent = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')")[0]["n"]
    # rozdělení posledních 7 dní do 10min oken → průměr a směrodatná odchylka
    rows = _query(
        "SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-7 day') "
        "GROUP BY strftime('%Y-%m-%d %H', ts), CAST(strftime('%M', ts) AS INT)/10")
    counts = [r["n"] for r in rows] or [0]
    mean = sum(counts) / len(counts)
    var = sum((c - mean) ** 2 for c in counts) / len(counts)
    std = var ** 0.5
    z = (recent - mean) / std if std > 0 else 0.0
    return {"recent_10min": recent, "baseline_mean": round(mean, 1),
            "baseline_std": round(std, 1), "z_score": round(z, 2),
            "anomaly": z >= 3.0}


@app.get("/api/analytics/heatmap")
def analytics_heatmap(request: Request, days: int = 30):
    """Útoky po hodině (0-23) × dni v týdnu (0=Po). Kdy útoky přicházejí."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT CAST(strftime('%w', ts) AS INT) AS dow, "
        "CAST(strftime('%H', ts) AS INT) AS hour, COUNT(*) AS n "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) GROUP BY dow, hour",
        (f"-{days} day",))
    # strftime %w: 0=neděle → přemapovat na 0=pondělí
    grid = [[0] * 24 for _ in range(7)]
    for r in rows:
        if r["dow"] is None or r["hour"] is None:
            continue  # neplatný ts formát
        dow = (r["dow"] + 6) % 7
        grid[dow][r["hour"]] += r["n"]
    return {"days": days, "grid": grid}


@app.get("/api/analytics/ports")
def analytics_ports(request: Request, days: int = 7, limit: int = 15):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT dst_port, COALESCE(protocol,'?') AS protocol, COUNT(*) AS n "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND dst_port > 0 "
        "GROUP BY dst_port ORDER BY n DESC LIMIT ?", (f"-{days} day", limit))
    return {"rows": rows}


@app.get("/api/analytics/correlation")
def analytics_correlation(request: Request, days: int = 7, limit: int = 20):
    """IP útočící na více vektorech/portech — koordinovaní útočníci."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT src_ip, country, COUNT(DISTINCT protocol) AS vectors, "
        "COUNT(DISTINCT dst_port) AS ports, COUNT(*) AS n "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != '' "
        "GROUP BY src_ip HAVING vectors > 1 OR ports > 3 "
        "ORDER BY vectors DESC, n DESC LIMIT ?", (f"-{days} day", limit))
    return {"rows": rows}


@app.get("/api/analytics/subnets")
def analytics_subnets(request: Request, days: int = 7, limit: int = 15):
    """Clustering útočníků do /24 sítí — odhalí botnet rozsahy."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT src_ip, country, isp FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != ''", (f"-{days} day",))
    buckets: dict = {}
    for r in rows:
        parts = r["src_ip"].split(".")
        if len(parts) != 4:
            continue
        net = ".".join(parts[:3]) + ".0/24"
        b = buckets.setdefault(net, {"subnet": net, "n": 0, "ips": set(),
                                     "country": r["country"], "isp": r["isp"]})
        b["n"] += 1
        b["ips"].add(r["src_ip"])
    out = sorted(
        ({"subnet": b["subnet"], "n": b["n"], "unique_ips": len(b["ips"]),
          "country": b["country"], "isp": b["isp"]} for b in buckets.values()),
        key=lambda x: x["unique_ips"], reverse=True)[:limit]
    return {"rows": out}


@app.get("/api/analytics/onthisday")
def analytics_onthisday(request: Request):
    """Dnes vs. stejný den minulý týden a před měsícem."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    def _cnt(sql):
        return _query(sql)[0]["n"]
    return {
        "today": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime')"),
        "last_week": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime','-7 day')"),
        "last_month": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime','-1 month')"),
    }


@app.get("/api/analytics/dbstats")
def analytics_dbstats(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    tables = {}
    conn = sqlite3.connect(DB_PATH)
    try:
        for t in ("attacks", "ban_history", "devices", "active_users", "audit_log"):
            try:
                tables[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except Exception:
                tables[t] = None
    finally:
        conn.close()
    size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    # tempo růstu: útoky za posledních 24h
    growth = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day')")[0]["n"]
    return {"size_bytes": size, "tables": tables, "attacks_per_day": growth,
            "retention_days": conf.DB_RETENTION_DAYS}


@app.get("/api/analytics/prediction")
def analytics_prediction(request: Request, days: int = 14):
    """Jednoduchá lineární projekce útoků na příští 3 dny (klouzavý trend)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(7, min(days, 60))
    rows = _query(
        "SELECT date(ts) AS day, COUNT(*) AS n FROM attacks "
        "WHERE ts >= date('now','localtime', ?) GROUP BY day ORDER BY day", (f"-{days} day",))
    counts = [r["n"] for r in rows]
    if len(counts) < 3:
        return {"history": counts, "forecast": []}
    # lineární regrese (least squares)
    n = len(counts)
    xs = list(range(n))
    mx = sum(xs) / n
    my = sum(counts) / n
    denom = sum((x - mx) ** 2 for x in xs) or 1
    slope = sum((xs[i] - mx) * (counts[i] - my) for i in range(n)) / denom
    intercept = my - slope * mx
    forecast = [max(0, round(slope * (n + i) + intercept)) for i in range(3)]
    return {"history": counts, "forecast": forecast, "trend": round(slope, 1)}


@app.get("/api/stats/asn")
def stats_asn(request: Request, days: int = 7, limit: int = 12):
    """Top ISP/ASN sítě podle počtu útoků — časté zdroje botnetů."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    limit = max(1, min(limit, 50))
    rows = _query(
        "SELECT isp, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) "
        "AND isp NOT IN ('','Unknown','Local','Invalid') "
        "GROUP BY isp ORDER BY n DESC LIMIT ?", (f"-{days} day", limit))
    return {"days": days, "rows": rows}


@app.get("/api/stats/trends")
def stats_trends(request: Request, days: int = 30):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT date(ts) AS day, COALESCE(protocol,'?') AS protocol, COUNT(*) AS n "
        "FROM attacks WHERE ts >= date('now','localtime', ?) GROUP BY day, protocol",
        (f"-{days} day",))
    bans = _query(
        "SELECT date(timestamp) AS day, COUNT(*) AS n FROM ban_history "
        "WHERE timestamp >= date('now','localtime', ?) GROUP BY day", (f"-{days} day",))
    cur = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= date('now','localtime', ?)",
                 (f"-{days} day",))[0]["n"]
    prev = _query(
        "SELECT COUNT(*) AS n FROM attacks WHERE ts >= date('now','localtime', ?) AND ts < date('now','localtime', ?)",
        (f"-{2 * days} day", f"-{days} day"))[0]["n"]
    return {"days": days, "rows": rows, "bans": bans,
            "total_current": cur, "total_previous": prev}


def _generate_report_html() -> str:
    top = _query(
        "SELECT src_ip, country, isp, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day') GROUP BY src_ip ORDER BY n DESC LIMIT 15")
    protos = _query(
        "SELECT COALESCE(protocol,'?') AS p, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day') GROUP BY p ORDER BY n DESC")
    bans = _query(
        "SELECT COUNT(*) AS n FROM ban_history WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day')")[0]["n"]
    devs = _query("SELECT COUNT(*) AS n, COALESCE(SUM(is_online),0) AS online FROM devices")[0]
    total = sum(p["n"] for p in protos)
    day = datetime.now().strftime("%Y-%m-%d")

    def _esc(v):
        return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    proto_rows = "".join(
        f"<tr><td>{_esc(p['p']).upper()}</td><td style='text-align:right'>{p['n']}</td></tr>"
        for p in protos)
    top_rows = "".join(
        f"<tr><td>{_esc(t['src_ip'])}</td><td>{_esc(t['country'] or '?')}</td>"
        f"<td>{_esc(t['isp'] or '—')}</td><td style='text-align:right'>{t['n']}×</td></tr>"
        for t in top)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Sentinel-Alert report {day}</title>
<style>
body{{background:#02060a;color:#cfe7ec;font-family:'JetBrains Mono',monospace;font-size:13px;padding:30px;}}
h1{{color:#f97316;font-size:18px;letter-spacing:2px;}} h2{{color:#4d7479;font-size:12px;letter-spacing:2px;margin-top:24px;}}
table{{border-collapse:collapse;width:100%;max-width:700px;}}
td,th{{border:1px solid #14333a;padding:5px 10px;text-align:left;}}
.stat{{display:inline-block;border:1px solid #14333a;padding:10px 18px;margin:4px;}}
.stat b{{font-size:20px;color:#f97316;display:block;}}
</style></head><body>
<h1>◤ SENTINEL-ALERT — DENNÍ REPORT {day}</h1>
<div>
<span class="stat"><b>{total}</b>útoků / 24h</span>
<span class="stat"><b>{bans}</b>fail2ban banů</span>
<span class="stat"><b>{devs['online']}/{devs['n']}</b>zařízení online</span>
</div>
<h2>◤ ÚTOKY PODLE VEKTORU</h2><table>{proto_rows or '<tr><td>—</td></tr>'}</table>
<h2>◤ TOP ÚTOČNÍCI</h2>
<table><tr><th>IP</th><th>Země</th><th>ISP</th><th>Útoků</th></tr>{top_rows or '<tr><td colspan=4>—</td></tr>'}</table>
<p style="color:#4d7479;margin-top:30px;">Vygenerováno automaticky · Sentinel-Alert</p>
</body></html>"""


@app.get("/api/reports")
def reports_list(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        return sorted(
            (f for f in os.listdir(REPORTS_DIR) if f.endswith((".html", ".pdf"))), reverse=True)
    except OSError:
        return []


@app.get("/api/reports/{name}")
def report_file(name: str, request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if "/" in name or ".." in name or not name.endswith((".html", ".pdf")):
        return JSONResponse({"error": "bad name"}, 400)
    path = os.path.join(REPORTS_DIR, name)
    if not os.path.exists(path):
        return JSONResponse({"error": "not found"}, 404)
    media = "application/pdf" if name.endswith(".pdf") else "text/html"
    return FileResponse(path, media_type=media)


@app.post("/api/reports/generate")
def report_generate_now(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    name = f"report-{datetime.now():%Y-%m-%d}.html"
    with open(os.path.join(REPORTS_DIR, name), "w") as f:
        f.write(_generate_report_html())
    return {"ok": True, "name": name}


# ── Watchlist + IP intelligence ───────────────────────────────────────────────
@app.get("/api/watchlist")
def watchlist_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return alerts.load_watchlist()


@app.post("/api/watchlist")
def watchlist_add(request: Request, payload: dict = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    entry = (payload.get("ip") or "").strip()
    if not entry:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    alerts.save_watchlist(alerts.load_watchlist() + [entry])
    _audit(_client_ip(request), "watchlist_add", entry)
    return {"ok": True, "watchlist": alerts.load_watchlist()}


@app.delete("/api/watchlist/{entry:path}")
def watchlist_del(entry: str, request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    items = [i for i in alerts.load_watchlist() if i != entry]
    alerts.save_watchlist(items)
    _audit(_client_ip(request), "watchlist_del", entry)
    return {"ok": True, "watchlist": items}


@app.get("/api/ip/{ip}/intel")
def ip_intel(request: Request, ip: str):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    lat, lon, country, isp = geoip.lookup(ip)
    protos = _query(
        "SELECT COALESCE(protocol,'?') AS protocol, COUNT(*) AS n, "
        "MIN(ts) AS first_ts, MAX(ts) AS last_ts "
        "FROM attacks WHERE src_ip=? GROUP BY protocol ORDER BY n DESC", (ip,))
    ports = _query(
        "SELECT dst_port, COUNT(*) AS n FROM attacks WHERE src_ip=? "
        "GROUP BY dst_port ORDER BY n DESC LIMIT 8", (ip,))
    recent = _query(
        "SELECT ts, protocol, dst_port, payload FROM attacks WHERE src_ip=? "
        "ORDER BY ts DESC LIMIT 12", (ip,))
    bans = _query(
        "SELECT COUNT(*) AS n, MAX(timestamp) AS last FROM ban_history WHERE ip=?", (ip,))
    # Reputační skóre 0-100 (vyšší = horší): útoky + vektory + bany + threat-intel
    total_atk = sum(p["n"] for p in protos)
    ban_n = (bans[0]["n"] if bans else 0) or 0
    score = min(100, (
        min(50, total_atk)            # objem útoků (max 50)
        + len(protos) * 8             # počet vektorů
        + min(20, ban_n * 5)          # fail2ban bany
        + (25 if threatintel.is_known_bad(ip) else 0)  # threat-intel feed
    ))
    return {
        "ip": ip, "lat": lat, "lon": lon, "country": country, "isp": isp,
        "asn": geoip.lookup_asn(ip), "watched": alerts.is_watched(ip),
        "known_bad": threatintel.is_known_bad(ip),
        "reputation": score,
        "protocols": protos, "ports": ports, "recent": recent,
        "bans": bans[0] if bans else {},
    }


@app.get("/api/pihole/data")
def pihole_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return pihole.data_store


# ── Service Monitor ───────────────────────────────────────────────────────────

import uuid as _uuid_mod

_SVC_PATH     = os.path.join(conf.DATA_DIR, "services.json")
_SVC_SETTINGS_PATH = os.path.join(conf.DATA_DIR, "svc_settings.json")

def _load_svc_settings() -> dict:
    try:
        with open(_SVC_SETTINGS_PATH) as f:
            return _json_mod.load(f)
    except Exception:
        return {}

def _save_svc_settings(cfg: dict):
    with open(_SVC_SETTINGS_PATH, "w") as f:
        _json_mod.dump(cfg, f, indent=2)

_svc_cfg = _load_svc_settings()
_svc_interval: int = int(_svc_cfg.get("interval_min", 5)) * 60

def _load_services() -> list:
    if os.path.exists(_SVC_PATH):
        try:
            with open(_SVC_PATH) as f:
                return _json_mod.load(f)
        except Exception:
            return []
    # Migrate from old domains.json
    old_path = os.path.join(os.path.dirname(_SVC_PATH), "domains.json")
    if os.path.exists(old_path):
        try:
            with open(old_path) as f:
                old = _json_mod.load(f)
            services = [_migrate_domain(d) for d in old]
            _save_services(services)
            return services
        except Exception:
            pass
    return []

def _migrate_domain(d: dict) -> dict:
    url = d.get("url", "")
    return {
        "id": str(_uuid_mod.uuid4()), "name": d.get("name", url),
        "type": "http", "target": url, "host": "", "port": None,
        "method": "GET", "expected_status": 200, "expected_text": "",
        "dns_query": "", "dns_server": "", "heartbeat_interval": 300,
        "ssl_verify": True, "enabled": True,
    }

def _save_services(services: list):
    os.makedirs(os.path.dirname(_SVC_PATH), exist_ok=True)
    with open(_SVC_PATH, "w") as f:
        _json_mod.dump(services, f, indent=2)

def _svc_db_store(service_id: str, status: str, response_ms, message: str = ""):
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO service_checks (service_id, ts, status, response_ms, message) VALUES (?,?,?,?,?)",
            (service_id, int(time.time()), status, response_ms, message),
        )
        cutoff = int(time.time()) - 30 * 86400
        cur.execute("DELETE FROM service_checks WHERE service_id=? AND ts<?", (service_id, cutoff))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"svc_db_store: {e}")

def _svc_db_history(service_id: str, limit: int = 50) -> list:
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT ts, status, response_ms FROM service_checks WHERE service_id=? ORDER BY ts DESC LIMIT ?",
            (service_id, limit),
        )
        rows = cur.fetchall()
        conn.close()
        return [{"ts": r[0], "status": r[1], "response_ms": r[2]} for r in reversed(rows)]
    except Exception:
        return []

def _svc_uptime(service_id: str, hours: int) -> float | None:
    try:
        cutoff = int(time.time()) - hours * 3600
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT status FROM service_checks WHERE service_id=? AND ts>=?",
            (service_id, cutoff),
        )
        rows = cur.fetchall()
        conn.close()
        if not rows:
            return None
        up = sum(1 for r in rows if r[0] == "up")
        return round(up / len(rows) * 100, 1)
    except Exception:
        return None

def _svc_last(service_id: str) -> dict | None:
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT ts, status, response_ms, message FROM service_checks WHERE service_id=? ORDER BY ts DESC LIMIT 1",
            (service_id,),
        )
        row = cur.fetchone()
        conn.close()
        if not row:
            return None
        return {"ts": row[0], "status": row[1], "response_ms": row[2], "message": row[3]}
    except Exception:
        return None

# ── Check functions ────────────────────────────────────────────────────────────

def _check_ssl_sync(hostname: str, port: int = 443, verify: bool = True) -> dict:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher_name = ssock.cipher()[0] if ssock.cipher() else ""
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (not_after - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        return {
            "valid": True, "days_left": days_left,
            "not_before": not_before.strftime("%Y-%m-%d"),
            "not_after": not_after.strftime("%Y-%m-%d"),
            "issuer_org": issuer.get("organizationName", ""),
            "issuer_cn": issuer.get("commonName", ""),
            "subject_cn": subject.get("commonName", ""),
            "sans": sans[:8],
            "tls_version": tls_version,
            "cipher": cipher_name,
        }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": str(e)}
    except Exception as e:
        return {"valid": False, "error": str(e)}

async def _check_http(svc: dict) -> dict:
    import urllib.request, urllib.error
    import ssl as _ssl_mod
    from urllib.parse import urlparse as _up
    url = (svc.get("target") or "").rstrip("/")
    method = (svc.get("method") or "GET").upper()
    exp_status = int(svc.get("expected_status") or 200)
    exp_text = svc.get("expected_text") or ""
    ssl_verify = svc.get("ssl_verify", True)
    result: dict = {"id": svc["id"], "type": svc.get("type", "http")}
    t0 = time.monotonic()
    try:
        loop = asyncio.get_running_loop()
        def _do():
            ctx = None if ssl_verify else _ssl_mod._create_unverified_context()
            req = urllib.request.Request(url, headers={"User-Agent": "sentinel-monitor/1.0"}, method=method)
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                body = resp.read(8192).decode("utf-8", errors="replace")
                svr = resp.headers.get("Server", "")
                xpb = resp.headers.get("X-Powered-By", "")
                return resp.status, resp.url, body, svr, xpb
        status_code, final_url, body, svr, xpb = await loop.run_in_executor(None, _do)
        result["status_code"] = status_code
        result["redirect_url"] = final_url if final_url != url else None
        status_ok = status_code == exp_status
        text_ok = (not exp_text) or (exp_text in body)
        result["up"] = status_ok and text_ok
        if not text_ok:
            result["message"] = f"text '{exp_text}' not found in body"
        elif not status_ok:
            result["message"] = f"expected {exp_status}, got {status_code}"
        else:
            result["message"] = f"HTTP {status_code}"
        result["server"] = svr
        result["x_powered_by"] = xpb
    except urllib.error.HTTPError as e:
        result["status_code"] = e.code
        result["up"] = False
        result["message"] = f"HTTP {e.code}"
        if e.headers:
            result["server"] = e.headers.get("Server", "")
            result["x_powered_by"] = e.headers.get("X-Powered-By", "")
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    try:
        p = _up(url)
        if p.scheme == "https":
            loop = asyncio.get_running_loop()
            result["ssl"] = await loop.run_in_executor(None, _check_ssl_sync, p.hostname, p.port or 443, ssl_verify)
    except Exception:
        pass
    return result


async def _check_security(url: str, ssl_verify: bool = True) -> list:
    """Check HTTP security headers and best practices. Returns [{name, status, detail}]."""
    import urllib.request, urllib.error
    import ssl as _ssl_mod
    from urllib.parse import urlparse as _up
    loop = asyncio.get_running_loop()

    def _fetch():
        ctx = None if ssl_verify else _ssl_mod._create_unverified_context()
        req = urllib.request.Request(url, headers={"User-Agent": "sentinel-security/1.0"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return hdrs, resp.status, resp.url
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            return hdrs, e.code, url

    try:
        hdrs, status, final_url = await loop.run_in_executor(None, _fetch)
    except Exception as e:
        return [{"name": "Connection", "status": "fail", "detail": str(e)}]

    findings = []
    is_https = _up(url).scheme == "https"

    # HTTPS redirect check (for http:// URLs)
    if not is_https:
        if final_url.startswith("https://"):
            findings.append({"name": "HTTPS Redirect", "status": "ok", "detail": f"→ {final_url}"})
        else:
            findings.append({"name": "HTTPS Redirect", "status": "fail", "detail": "no redirect to HTTPS"})

    # HSTS (only meaningful on HTTPS)
    hsts = hdrs.get("strict-transport-security", "")
    if is_https:
        if hsts:
            max_age = 0
            for part in hsts.split(";"):
                p = part.strip()
                if p.lower().startswith("max-age="):
                    try: max_age = int(p.split("=")[1])
                    except: pass
            st = "ok" if max_age >= 31536000 else "warn"
            findings.append({"name": "HSTS", "status": st, "detail": hsts[:80]})
        else:
            findings.append({"name": "HSTS", "status": "fail", "detail": "missing"})

    # X-Frame-Options
    xfo = hdrs.get("x-frame-options", "")
    csp_val = hdrs.get("content-security-policy", "")
    if xfo:
        findings.append({"name": "X-Frame-Options", "status": "ok", "detail": xfo})
    elif "frame-ancestors" in csp_val:
        findings.append({"name": "X-Frame-Options", "status": "ok", "detail": "covered by CSP frame-ancestors"})
    else:
        findings.append({"name": "X-Frame-Options", "status": "warn", "detail": "missing"})

    # X-Content-Type-Options
    xcto = hdrs.get("x-content-type-options", "")
    if "nosniff" in xcto.lower():
        findings.append({"name": "X-Content-Type-Options", "status": "ok", "detail": "nosniff"})
    else:
        findings.append({"name": "X-Content-Type-Options", "status": "warn", "detail": "missing"})

    # Content-Security-Policy
    if csp_val:
        findings.append({"name": "CSP", "status": "ok", "detail": csp_val[:100] + ("…" if len(csp_val) > 100 else "")})
    else:
        findings.append({"name": "CSP", "status": "warn", "detail": "missing"})

    # Referrer-Policy
    rp = hdrs.get("referrer-policy", "")
    if rp:
        findings.append({"name": "Referrer-Policy", "status": "ok", "detail": rp})
    else:
        findings.append({"name": "Referrer-Policy", "status": "warn", "detail": "missing"})

    # Server header (version disclosure)
    srv = hdrs.get("server", "")
    if srv:
        import re as _re
        if _re.search(r"\d+\.\d+", srv):
            findings.append({"name": "Server Header", "status": "warn", "detail": f"version exposed: {srv}"})
        else:
            findings.append({"name": "Server Header", "status": "ok", "detail": srv})

    # X-Powered-By (info disclosure)
    xpb = hdrs.get("x-powered-by", "")
    if xpb:
        findings.append({"name": "X-Powered-By", "status": "warn", "detail": f"exposes tech: {xpb}"})

    # Permissions-Policy
    pp = hdrs.get("permissions-policy", "") or hdrs.get("feature-policy", "")
    if pp:
        findings.append({"name": "Permissions-Policy", "status": "ok", "detail": pp[:80]})
    else:
        findings.append({"name": "Permissions-Policy", "status": "warn", "detail": "missing"})

    return findings

async def _check_tcp(svc: dict) -> dict:
    host = svc.get("host") or svc.get("target") or ""
    port = int(svc.get("port") or 80)
    result: dict = {"id": svc["id"], "type": "tcp"}
    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        result["up"] = True
        result["message"] = f"port {port} open"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result

async def _check_ping(svc: dict) -> dict:
    host = svc.get("host") or svc.get("target") or ""
    result: dict = {"id": svc["id"], "type": "ping"}
    t0 = time.monotonic()
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", "2", host,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        ret = await asyncio.wait_for(proc.wait(), timeout=6)
        result["up"] = (ret == 0)
        result["message"] = "reachable" if ret == 0 else "no response"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result

async def _check_dns(svc: dict) -> dict:
    query = svc.get("dns_query") or svc.get("host") or svc.get("target") or ""
    dns_server = svc.get("dns_server") or ""
    result: dict = {"id": svc["id"], "type": "dns"}
    t0 = time.monotonic()
    try:
        if dns_server:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", f"@{dns_server}", query,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            out = stdout.decode().strip()
            result["up"] = bool(out)
            result["message"] = out.split("\n")[0][:80] if out else "no answer"
        else:
            loop = asyncio.get_running_loop()
            addrs = await asyncio.wait_for(
                loop.run_in_executor(None, socket.getaddrinfo, query, None), timeout=5
            )
            result["up"] = bool(addrs)
            result["message"] = addrs[0][4][0] if addrs else "no answer"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result

_heartbeat_last: dict[str, float] = {}

async def _check_heartbeat(svc: dict) -> dict:
    svc_id = svc["id"]
    interval = int(svc.get("heartbeat_interval") or 300)
    result: dict = {"id": svc_id, "type": "heartbeat"}
    last = _heartbeat_last.get(svc_id)
    if last:
        age = int(time.time() - last)
        result["up"] = age <= interval * 1.5
        result["message"] = f"last ping {age}s ago (max {int(interval * 1.5)}s)"
        result["response_ms"] = age * 1000
    else:
        result["up"] = False
        result["message"] = "no heartbeat received yet"
        result["response_ms"] = None
    return result

async def _run_check(svc: dict) -> dict:
    t = svc.get("type", "http")
    if t in ("http", "https"):
        return await _check_http(svc)
    if t == "tcp":
        return await _check_tcp(svc)
    if t == "ping":
        return await _check_ping(svc)
    if t == "dns":
        return await _check_dns(svc)
    if t == "heartbeat":
        return await _check_heartbeat(svc)
    return {"id": svc["id"], "up": False, "message": f"unknown type: {t}"}

_svc_prev_state: dict[str, str] = {}

async def _store_check_result(svc: dict, result: dict):
    svc_id = svc["id"]
    up = result.get("up", False)
    status = "up" if up else "down"
    msg = result.get("message") or ""
    rms = result.get("response_ms")
    _svc_db_store(svc_id, status, rms, msg)
    # Security scan for HTTP/HTTPS services (stored in last_result.security)
    if svc.get("type") in ("http", "https") and up and svc.get("target"):
        try:
            result["security"] = await _check_security(svc["target"], bool(svc.get("ssl_verify", True)))
        except Exception as _sec_err:
            print(f"security scan failed for {svc.get('target')}: {_sec_err}")
    # Update last_result in services.json
    services = _load_services()
    for s in services:
        if s["id"] == svc_id:
            s["last_result"] = {k: v for k, v in result.items() if k != "id"}
            s["last_checked"] = int(time.time())
            break
    _save_services(services)
    # Bridge notification on state change
    prev = _svc_prev_state.get(svc_id)
    if prev is not None and prev != status:
        await bridge.forward({
            "type": "service",
            "service_id": svc_id,
            "service_name": svc.get("name", svc_id),
            "service_type": svc.get("type", "http"),
            "target": svc.get("target") or svc.get("host", ""),
            "state": status,
            "message": msg,
        })
    _svc_prev_state[svc_id] = status

async def _svc_bg_loop():
    global _svc_interval
    while True:
        await asyncio.sleep(_svc_interval)
        try:
            services = _load_services()
            enabled = [s for s in services if s.get("enabled", True)]
            if enabled:
                results = await asyncio.gather(*[_run_check(s) for s in enabled], return_exceptions=True)
                for svc, res in zip(enabled, results):
                    if isinstance(res, Exception):
                        res = {"id": svc["id"], "up": False, "message": str(res)}
                    await _store_check_result(svc, res)
        except Exception as e:
            print(f"svc_bg_loop: {e}")

# ── Service API ───────────────────────────────────────────────────────────────

# Service checky: cteni admin/viewer/token, zapis jen admin. Drive byly
# vsechny cesty otevrene, takze kdokoliv v siti mohl checky mazat.
@app.get("/api/services")
async def services_list(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    admin = _request_role(request) == "a"
    out = []
    for s in services:
        entry = dict(s)
        if not admin:
            entry.pop("token", None)   # token heartbeatu jen adminovi
        entry["last_check_db"] = _svc_last(s["id"])
        entry["uptime_24h"]    = _svc_uptime(s["id"], 24)
        entry["uptime_30d"]    = _svc_uptime(s["id"], 720)
        entry["spark"]         = _svc_db_history(s["id"], 50)
        out.append(entry)
    return out

@app.post("/api/services")
async def services_add(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    stype = (payload.get("type") or "http").lower()
    name  = (payload.get("name") or "").strip()
    if stype in ("http", "https"):
        target = (payload.get("target") or "").strip()
        if not target:
            return JSONResponse({"error": "target required"}, status_code=400)
        if not target.startswith(("http://", "https://")):
            target = f"{stype}://" + target
        payload["target"] = target
    elif stype in ("tcp", "ping", "dns"):
        if not (payload.get("host") or "").strip():
            return JSONResponse({"error": "host required"}, status_code=400)
    svc = {
        "id": str(_uuid_mod.uuid4()), "name": name or payload.get("target") or payload.get("host", ""),
        "type": stype, "target": payload.get("target", ""), "host": payload.get("host", ""),
        "port": payload.get("port"), "method": payload.get("method", "GET"),
        "expected_status": int(payload.get("expected_status") or 200),
        "expected_text": payload.get("expected_text", ""),
        "dns_query": payload.get("dns_query", ""), "dns_server": payload.get("dns_server", ""),
        "heartbeat_interval": int(payload.get("heartbeat_interval") or 300),
        "ssl_verify": bool(payload.get("ssl_verify", True)),
        "enabled": True,
    }
    if stype == "heartbeat":
        svc["token"] = secrets.token_urlsafe(24)
    services = _load_services()
    services.append(svc)
    _save_services(services)
    return {"ok": True, "id": svc["id"]}

@app.post("/api/services/preview")
async def services_preview(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    """Run check + security scan on a service definition without saving."""
    stype = (payload.get("type") or "http").lower()
    target = (payload.get("target") or "").strip()
    if stype in ("http", "https") and target and not target.startswith(("http://", "https://")):
        target = f"{stype}://" + target
    svc = {
        "id": "preview",
        "name": payload.get("name", "preview"),
        "type": stype,
        "target": target,
        "host": (payload.get("host") or "").strip(),
        "port": payload.get("port"),
        "method": (payload.get("method") or "GET").upper(),
        "expected_status": int(payload.get("expected_status") or 200),
        "expected_text": payload.get("expected_text") or "",
        "dns_query": (payload.get("dns_query") or "").strip(),
        "dns_server": (payload.get("dns_server") or "").strip(),
        "heartbeat_interval": int(payload.get("heartbeat_interval") or 300),
        "ssl_verify": bool(payload.get("ssl_verify", True)),
        "enabled": True,
    }
    check_result = await _run_check(svc)
    security = []
    if stype in ("http", "https") and target:
        security = await _check_security(target, svc["ssl_verify"])
    return {"check": check_result, "security": security}

@app.delete("/api/services/{sid}")
async def services_delete(sid: str, request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    new = [s for s in services if s["id"] != sid]
    if len(new) == len(services):
        return JSONResponse({"error": "not found"}, status_code=404)
    _save_services(new)
    _svc_prev_state.pop(sid, None)
    _heartbeat_last.pop(sid, None)
    return {"ok": True}

@app.post("/api/services/check")
async def services_check_all(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    enabled = [s for s in services if s.get("enabled", True)]
    results = await asyncio.gather(*[_run_check(s) for s in enabled], return_exceptions=True)
    out = []
    for svc, res in zip(enabled, results):
        if isinstance(res, Exception):
            res = {"id": svc["id"], "up": False, "message": str(res)}
        await _store_check_result(svc, res)
        out.append(res)
    return out

@app.post("/api/services/{sid}/check")
async def services_check_one(sid: str, request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid), None)
    if not svc:
        return JSONResponse({"error": "not found"}, status_code=404)
    res = await _run_check(svc)
    await _store_check_result(svc, res)
    return res

@app.get("/api/services/settings")
async def svc_settings_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    cfg = _load_svc_settings()
    return {"interval_min": int(cfg.get("interval_min", 5))}

@app.post("/api/services/settings")
async def svc_settings_post(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    global _svc_interval
    cfg = _load_svc_settings()
    if "interval_min" in payload:
        mins = max(1, min(60, int(payload["interval_min"])))
        cfg["interval_min"] = mins
        _svc_interval = mins * 60
    _save_svc_settings(cfg)
    return {"ok": True, "interval_min": cfg["interval_min"]}

@app.post("/api/heartbeat/{sid}")
async def heartbeat_ping(sid: str, request: Request):
    """Ping sledovane sluzby. Vyzaduje token sluzby v hlavicce
    X-Heartbeat-Token (zalozi se se sluzbou, ukaze se v jejim detailu)."""
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid and s.get("type") == "heartbeat"), None)
    tok = request.headers.get("X-Heartbeat-Token") or ""
    if not svc or not svc.get("token") or not hmac.compare_digest(tok, str(svc["token"])):
        return JSONResponse({"error": "not found"}, status_code=404)
    _heartbeat_last[sid] = time.time()
    return {"ok": True, "ts": int(_heartbeat_last[sid])}


@app.exception_handler(404)
async def not_found(_, __):
    return JSONResponse({"error": "not found"}, status_code=404)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host=conf.SERVER_HOST, port=conf.SERVER_PORT, reload=False)

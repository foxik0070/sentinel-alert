"""Sentinel Alert: application creation, lifespan (startup/shutdown), middleware
and router inclusion. Routes live in the routes/ package, shared state and
helpers in app_core.py, background pieces in runtime.py and the service
monitoring backend in service_checks.py."""
import asyncio
import logging
import os
import re
import sqlite3
import sys
import time
import types
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

import alerts
import asn_refresh
import blocklist
import bridge
import conf
import texts
import ldapauth  # noqa: F401  (tests reach it as app.ldapauth)
import db_init
import honeypot
import honeypot_ipc
import honeypot_watch
import router_watch
import mqtt_pub
import playbooks
import siem_export
import mikrotik
import pihole
import proxy_monitor
import tasks
import threatintel

import app_core
import runtime
import service_checks
from app_core import (
    BASE_DIR, DB_PATH, STATIC_DIR, _audit, _broadcast_queue,
    _clients, _cross_origin, _detect_home, _is_authed, _log_buffer, _prune_audit_noise, _proxy_attack_history, _query,
)
from runtime import _broadcaster, _config_selftest, _heartbeat_loop
from service_checks import _svc_bg_loop
from routes import (
    analytics, attacks, auth, data, devices, feed, firewall, intel, live, public, reports,
    services, sniproxy, webhook, embed, phone, evaluation, traps, transfer,
)
from routes.attacks import summary
from routes.data import (
    BACKUP_DIR, LAST_VERIFY, _prune_backups, backup_failed, make_backups, rsync_offsite, verify_and_record,
)
from routes.reports import REPORTS_DIR, _generate_report_html


class _NoTokensInLog(logging.Filter):
    """Tokens may come in the path of the webhook or as ?token=: the access log must not keep them."""
    _SECRET = re.compile(r"(/api/webhook/)[^?\s]+|([?&]token=)[^&\s]+")

    def filter(self, record):
        if isinstance(record.args, tuple) and len(record.args) == 5:
            args = list(record.args)
            args[2] = self._SECRET.sub(lambda m: (m[1] or m[2]) + "***", str(args[2]))
            record.args = tuple(args)
        return True


logging.getLogger("uvicorn.access").addFilter(_NoTokensInLog())


def _db_maintenance() -> tuple:
    """Retention and VACUUM (seconds on a big database: runs in a thread). Returns the numbers of deleted rows."""
    conn = sqlite3.connect(DB_PATH, timeout=30)
    try:
        cutoff = f"-{conf.DB_RETENTION_DAYS} day"
        n1 = conn.execute("DELETE FROM attacks WHERE ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?)", (cutoff,)).rowcount
        n2 = conn.execute("DELETE FROM ban_history WHERE timestamp < strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?)", (cutoff,)).rowcount
        try:
            old = str(datetime.now() - timedelta(days=30))
            # the last change before the limit stays: it says in which state the kept period begins
            conn.execute("DELETE FROM device_presence WHERE ts < ? AND EXISTS (SELECT 1 FROM device_presence AS n "
                         "WHERE n.mac = device_presence.mac AND n.ts > device_presence.ts AND n.ts < ?)", (old, old))
        except sqlite3.OperationalError:
            pass
        try:
            for table in ("maze_moves", "decoy_tokens", "webmaze"):
                conn.execute(f"DELETE FROM {table} WHERE ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?)", (cutoff,))
        except sqlite3.OperationalError:
            pass                      # a database not opened by this version yet
        try:
            _prune_audit_noise(conn, conf.DB_RETENTION_DAYS)
            if conf.DB_AUDIT_RETENTION_DAYS > 0:
                old = datetime.now() - timedelta(days=conf.DB_AUDIT_RETENTION_DAYS)
                conn.execute("DELETE FROM audit_log WHERE action != 'mikrotik_unblock' AND ts < ?", (old.isoformat(),))
        except sqlite3.OperationalError:
            pass                      # no audit_log table yet
        conn.commit()
        try:
            service_checks._svc_db_drop()      # history of services removed by hand from the file
        except sqlite3.OperationalError:
            pass
        free, pages = (conn.execute(f"PRAGMA {p}").fetchone()[0] for p in ("freelist_count", "page_count"))
        if free * 5 >= pages:           # it writes the whole database again, on an SD card
            conn.execute("VACUUM")
        return n1, n2
    finally:
        conn.close()


def _queue_from_thread(*events: dict) -> None:
    """Events of another thread: asyncio.Queue is not thread safe, the event loop puts them in."""
    def _put():
        for ev in events:
            try:
                _broadcast_queue.put_nowait(ev)
            except asyncio.QueueFull:
                return

    try:
        app_core._loop.call_soon_threadsafe(_put)
    except RuntimeError:            # the loop is closed, Alert is stopping
        pass


def _open_secrets() -> list:
    """(path, mode) of files with secrets that others may read or change (after a restore or a change by hand)."""
    ssh_keys = [k for k in (conf.SSH_KEY, conf.MIKROTIK_SSH_KEY) if k]
    files = [(conf.CONF_PATH, 0o027), (conf.UI_SETTINGS_PATH, 0o027), (str(bridge.CFG_PATH), 0o027),
             (conf.SSL_KEY or "", 0o027), *((k, 0o077) for k in ssh_keys)]
    out = []
    for path, refused in files:
        try:
            mode = os.stat(path).st_mode & 0o777
        except (OSError, ValueError):
            continue
        if mode & refused:
            out.append((path, f"{mode:o}"))
    return out


CATCH_UP_DELAY = 300            # seconds after the start
BACKUP_OVERDUE = 26 * 3600


def backup_overdue(directory: str, now: float = None) -> bool:
    """True when there are backups and the newest is older than 26 hours (a new installation waits for the night)."""
    try:
        newest = max((os.path.getmtime(os.path.join(directory, n)) for n in os.listdir(directory)
                      if n.startswith("alerts-")), default=None)
    except OSError:
        return False
    return newest is not None and (now or time.time()) - newest > BACKUP_OVERDUE


def _remember_proxy_attack(entry: dict) -> None:
    """The attacks through the proxy of the last 24 hours, kept for the globe."""
    _proxy_attack_history.append(entry)
    cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
    while _proxy_attack_history and _proxy_attack_history[0].get("ts", "") < cutoff:
        _proxy_attack_history.popleft()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_init.init()
    conf.keep_auth_secret()
    alerts.configure(
        enabled=conf.ALERTS_ENABLED,
        ntfy_url=conf.ALERTS_NTFY_URL,
        telegram_token=conf.ALERTS_TELEGRAM_TOKEN,
        telegram_chat=conf.ALERTS_TELEGRAM_CHAT,
        slack_webhook=conf.ALERTS_SLACK_WEBHOOK,
        discord_webhook=conf.ALERTS_DISCORD_WEBHOOK,
        rocketchat_webhook=conf.ALERTS_ROCKETCHAT_WEBHOOK,
        smtp_host=conf.ALERTS_SMTP_HOST, smtp_port=conf.ALERTS_SMTP_PORT, smtp_ca=conf.ALERTS_SMTP_CA,
        smtp_user=conf.ALERTS_SMTP_USER, smtp_pass=conf.ALERTS_SMTP_PASS,
        smtp_to=conf.ALERTS_SMTP_TO,
        syslog_host=conf.ALERTS_SYSLOG_HOST, syslog_port=conf.ALERTS_SYSLOG_PORT,
        quiet_hours=conf.ALERTS_QUIET_HOURS, **{name + "_only": v for name, v in conf.ALERTS_ONLY.items()},
    )
    await _detect_home()
    await honeypot_ipc.start(_broadcast_queue)
    evaluation.note_notice()
    blocklist.start()
    threatintel.start(conf.THREATINTEL_ENABLED)
    asn_refresh.start(conf.GEOIP_ASN_REFRESH, conf.GEOIP_CITY_REFRESH)
    app_core._loop = asyncio.get_event_loop()
    # The key comes from the configuration ([scanner] ssh_key). Previously a path
    # next to the code was hardcoded here, which the package does not ship — so MikroTik and the proxy monitor
    # never got through SSH on a package install and nobody found out.
    proxy_monitor.start(
        server=conf.PROXY_SERVER,
        ssh_user=conf.PROXY_SSH_USER,
        log_files=conf.PROXY_LOG_FILES,
        ssh_key=conf.SSH_KEY,
    )
    mikrotik.IGNORE = conf.MIKROTIK_AUTO_BLOCK_IGNORE  # whitelist for all blocks
    mikrotik.start(
        host=conf.MIKROTIK_HOST,
        ssh_user=conf.MIKROTIK_SSH_USER,
        ssh_key=conf.MIKROTIK_SSH_KEY or conf.SSH_KEY,
    )
    pihole.start(
        hosts=conf.PIHOLE_HOSTS,
        primary=conf.PIHOLE_PRIMARY,
        password=conf.PIHOLE_PASSWORD,
        verify_tls=conf.PIHOLE_VERIFY_TLS,
        ca_bundle=conf.PIHOLE_CA_BUNDLE,
    )
    siem_export.start(conf.SIEM_URL, conf.SIEM_INDEX, conf.SIEM_USER, conf.SIEM_PASSWORD,
                      conf.SIEM_VERIFY_TLS, conf.SIEM_CA_BUNDLE)
    bridge.load_queue()
    mqtt_pub.start(conf.MQTT_HOST, conf.MQTT_PORT, conf.MQTT_USER,
                   conf.MQTT_PASSWORD, conf.MQTT_PREFIX, conf.MQTT_TLS, conf.MQTT_CA)

    # Response playbooks — callbacks into MikroTik / alerts / log
    def _pb_notify(title, msg):
        alerts.notify(title, msg, group=msg.split(" ", 1)[0], kind="attack")        # the message begins with the address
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

    playbooks.set_callbacks(block=runtime.playbook_block, notify=_pb_notify, tag=_pb_tag)

    def _sniproxy_attack(ev: dict):
        entry = {**ev, "source": "proxy"}
        try:                        # the web walks the history: only the event loop changes it
            app_core._loop.call_soon_threadsafe(_remember_proxy_attack, entry)
        except RuntimeError:
            pass
        # Persist to DB so events survive restarts; what an earlier run recorded goes no further
        if not proxy_monitor.record_attack(DB_PATH, ev):
            return
        _queue_from_thread(entry, {
            "type": "log", "level": "attack", "source": "proxy",
            "ts": ev["ts"],
            "msg": f"{ev['protocol'].upper()} :{ev['dst_port']} ← {ev['src_ip']} ({ev.get('country','?')}) [{ev.get('domain','')}]",
        })

    proxy_monitor.set_attack_callback(_sniproxy_attack)

    def _proxy_warn(ev: dict):
        _queue_from_thread(ev)
        asyncio.run_coroutine_threadsafe(bridge.forward(ev), app_core._loop)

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
                               "ts": now, **texts.log_event("bans_in_db_log", n=n, proto=proto.upper())})
                else:
                    for proto, n in cur_bans.items():
                        diff = n - prev_bans.get(proto, 0)
                        if diff > 0:
                            _emit({"type": "log", "level": "attack", "source": proto,
                                   "ts": now, **texts.log_event("bans_new_log", n=diff, proto=proto.upper())})
                prev_bans = cur_bans

                # active_users changes
                if user_count != prev_users:
                    if prev_users >= 0:
                        diff = user_count - prev_users
                        sign = "+" if diff > 0 else ""
                        _emit({"type": "log", "level": "info", "source": "who",
                               "ts": now,
                               **texts.log_event("users_change_log", n=user_count, diff=f"{sign}{diff}")})
                    else:
                        _emit({"type": "log", "level": "good", "source": "who",
                               "ts": now, **texts.log_event("users_log", n=user_count)})
                prev_users = user_count

                first_run = False
            except Exception:
                pass

    async def _anomaly_watcher():
        """Spike detection — attacks in the last 10 min well above the baseline (24h average)."""
        await asyncio.sleep(180)  # let data accumulate
        last_alert = 0.0
        while True:
            await asyncio.sleep(300)  # check every 5 min
            try:
                recent = _query(
                    "SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')"
                )[0]["n"]
                # baseline: average per 10 min over the last 24h (excluding the last 10 min)
                base_total = _query(
                    "SELECT COUNT(*) AS n FROM attacks "
                    "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-24 hours') AND ts < strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')"
                )[0]["n"]
                baseline = base_total / 143  # 143 ten-minute windows in 24h
            except Exception:
                continue
            # spike: at least 10 attacks and ≥3× baseline (also on a quiet instance); anti-spam 30 min
            if recent >= 10 and recent >= 3 * baseline and time.time() - last_alert > 1800:
                last_alert = time.time()
                factor = round(recent / max(baseline, 1), 1)
                alerts.notify(texts.t("spike_title"), texts.t("spike_body", n=recent, f=factor), kind="attack")
                try:
                    _broadcast_queue.put_nowait({
                        "type": "log", "level": "attack", "source": "anomaly",
                        "ts": datetime.now().isoformat(),
                        **texts.log_event("spike_log", n=recent, f=factor)})
                except asyncio.QueueFull:
                    pass

    async def _quiet_summary():
        while True:
            await asyncio.sleep(60)
            alerts.flush_quiet()

    async def _mqtt_publisher():
        """Periodically publishes metrics over MQTT for Home Assistant (every 60 s)."""
        if not conf.MQTT_HOST:
            return
        failed = False
        while True:
            await asyncio.sleep(60)
            try:
                s = await asyncio.to_thread(summary)
                mqtt_pub.publish({
                    "attacks_today": s.get("attacks_today", 0),
                    "attacks_last_hour": s.get("attacks_last_hour", 0),
                    "top_vector": s.get("top_vector") or "none",
                    "hot_country": s.get("hot_country") or "none",
                    "devices_online": s.get("devices_online", 0),
                    "devices_total": s.get("devices_total", 0),
                    "pihole_block_pct": s.get("pihole_block_pct") or 0,
                })
                failed = False
            except Exception as e:
                if not failed:
                    print(f"mqtt: metrics not published: {e!r}", flush=True)
                failed = True

    async def _alerts_watcher():
        """New device in the LAN / device offline → log event + push notification."""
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
                tasks.device_changes(rows, prev_macs, prev_online, _broadcast_queue)
            prev_macs = macs
            prev_online = {r["mac"]: bool(r["is_online"]) for r in rows}

    async def _daily_jobs():
        """04:30 DB maintenance (retention, indexes, VACUUM) · 06:00 daily HTML report."""
        from datetime import timedelta
        try:
            conn = sqlite3.connect(DB_PATH)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ban_ip ON ban_history(ip)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ban_ts ON ban_history(timestamp)")
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"daily jobs: indexes not created: {e!r}", flush=True)
        catch_up = backup_overdue(BACKUP_DIR)
        while True:
            now = datetime.now()
            jobs = []
            for hh, mm, kind in ((4, 0, "backup"), (4, 30, "db"), (6, 0, "report")):
                t = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
                if t <= now:
                    t += timedelta(days=1)
                jobs.append((t, kind))
            t, kind = min(jobs)
            if catch_up:                # the machine was off at 4:00: do not wait for another night
                t, kind, catch_up = now + timedelta(seconds=CATCH_UP_DELAY), "backup", False
            await asyncio.sleep(max(1, (t - datetime.now()).total_seconds()))
            level = "good"
            try:
                if kind == "db":
                    n1, n2 = await asyncio.to_thread(_db_maintenance)
                    if conf.router_blocking():
                        _expired = await asyncio.to_thread(
                            mikrotik.expire_permanent, "sentinel-honeypot",
                            conf.MIKROTIK_HONEYPOT_BLOCK_DAYS)
                        for _ip in _expired:
                            _audit("system", "mikrotik_honeypot_expire", _ip)
                    said = texts.log_event("maintenance_log", attacks=n1, bans=n2, days=conf.DB_RETENTION_DAYS)
                elif kind == "backup":
                    paths = await asyncio.to_thread(make_backups)
                    # retention: keep the last 7 backups of each kind
                    await asyncio.to_thread(_prune_backups, 7)
                    size_mb = os.path.getsize(paths[0]) / 1e6
                    said = texts.log_event("backup_done_log", files=f"{os.path.basename(paths[0])} ({size_mb:.1f} MB)"
                                           + "".join(f" + {os.path.basename(p)}" for p in paths[1:]))
                    problems = await asyncio.to_thread(verify_and_record, *paths)
                    if problems:
                        _audit("system", "backup_unusable", "; ".join(problems)[:300])
                        texts.add(said, " - NOT USABLE: " + "; ".join(problems))
                    # Optional offsite copy via rsync
                    if conf.BACKUP_RSYNC_TARGET:
                        why = await asyncio.to_thread(
                            rsync_offsite, [*paths], conf.BACKUP_RSYNC_TARGET, conf.SSH_KEY)
                        if why:
                            why = f"offsite copy (rsync): {why}"
                            _audit("system", "backup_offsite_failed", why)
                            if not problems:          # Sentinel shows it in the backup finding
                                LAST_VERIFY.update(ok=False, problems=[why])
                            texts.add(said, f" - {why}")
                            level = "warn"
                        else:
                            texts.add(said, f" → rsync {conf.BACKUP_RSYNC_TARGET}")
                else:
                    os.makedirs(REPORTS_DIR, exist_ok=True)
                    name = f"report-{datetime.now():%Y-%m-%d}.html"
                    with open(os.path.join(REPORTS_DIR, name), "w") as f:
                        f.write(_generate_report_html())
                    files = sorted(f for f in os.listdir(REPORTS_DIR) if f.endswith(".html"))
                    for old in files[:-30]:
                        os.remove(os.path.join(REPORTS_DIR, old))
                    said = texts.log_event("report_done_log", name=name)
                _broadcast_queue.put_nowait({
                    "type": "log", "level": level, "source": "system",
                    "ts": datetime.now().isoformat(), **said,
                })
            except Exception as e:
                if kind == "backup":
                    why = conf.dir_problem(BACKUP_DIR) or f"{type(e).__name__}: {str(e)[:120]}"
                    backup_failed(why)
                    try:
                        _broadcast_queue.put_nowait({"type": "log", "level": "warn", "source": "system",
                                                     "ts": datetime.now().isoformat(), **texts.log_event("backup_failed_log", why=why)})
                    except asyncio.QueueFull:
                        pass
                else:
                    why = f"{type(e).__name__}: {str(e)[:200]}"
                    print(f"daily jobs: {kind} failed: {why}", flush=True)
                    bridge.job_result(kind, why)
                    try:
                        _broadcast_queue.put_nowait({"type": "log", "level": "warn", "source": "system",
                                                     "ts": datetime.now().isoformat(),
                                                     **texts.log_event(f"job_{kind}_failed_log", why=why)})
                    except asyncio.QueueFull:
                        pass
            else:
                if kind != "backup":          # the backup has its own finding
                    bridge.job_result(kind, "")

    bg = [
        asyncio.create_task(_broadcaster()),
        asyncio.create_task(_alerts_watcher()),
        asyncio.create_task(_mqtt_publisher()),
        asyncio.create_task(_anomaly_watcher()),
        asyncio.create_task(_daily_jobs()),
        asyncio.create_task(_heartbeat_loop()),
        asyncio.create_task(honeypot_watch.run(_broadcast_queue)),
        asyncio.create_task(router_watch.run(_broadcast_queue)),
        asyncio.create_task(tasks.periodic_scanner(_broadcast_queue)),
        asyncio.create_task(tasks.periodic_collector(_broadcast_queue)),
        asyncio.create_task(tasks.enrich_unknown_isp(_broadcast_queue)),
        asyncio.create_task(tasks.periodic_who_collector(_broadcast_queue)),
        asyncio.create_task(_svc_bg_loop()),
        asyncio.create_task(_ban_watcher()),
        asyncio.create_task(_quiet_summary()),
    ]
    _log_buffer.append({"type": "log", "level": "good", "source": "system",
                        "ts": datetime.now().isoformat(), "msg": "Sentinel-Alert online"})
    for path, mode in _open_secrets():
        print(f"[!] {path} has mode {mode}: it holds secrets, close it", flush=True)
        _log_buffer.append({"type": "log", "level": "warn", "source": "system",
                            "ts": datetime.now().isoformat(), **texts.log_event("perm_log", path=path, mode=mode)})
    why = conf.dir_problem(BACKUP_DIR)          # said at the start, not only when the nightly backup fails
    if why:
        backup_failed(why)
        _log_buffer.append({"type": "log", "level": "warn", "source": "system",
                            "ts": datetime.now().isoformat(), **texts.log_event("backup_failed_log", why=why)})
    if not conf.BACKUP_PUBLIC_KEY:              # said once, not a fault: backups run as before
        _log_buffer.append({"type": "log", "level": "info", "source": "system",
                            "ts": datetime.now().isoformat(), **texts.log_event("backup_plain_log")})
    asyncio.create_task(_config_selftest())
    try:
        yield
    finally:
        # Graceful shutdown — persist state and cleanly stop tasks
        print("Sentinel-Alert: graceful shutdown…")
        try:
            proxy_monitor.save_state()
        except Exception:
            pass
        for t in bg:
            t.cancel()
        bridge.save_queue()
        siem_export.save_queue()
        # Close client WS connections
        for ws in list(_clients):
            try:
                await ws.close()
            except Exception:
                pass


# The generated API schema and its browsable pages would list every route to anyone who can reach the port.
app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


# GZip large JSON responses (pihole, trends…)
from fastapi.middleware.gzip import GZipMiddleware
app.add_middleware(GZipMiddleware, minimum_size=1024)


# Security headers on all responses.
#
# Content-Security-Policy: no inline script at all (every control uses data-click / data-change, see
# static/js/00-actions.js), so markup that gets into the page from outside cannot run code. Nothing can be
# loaded from or sent to another origin: images, fonts and requests are limited to this site (plus the
# WebSocket of the same host, written out because "self" does not cover it in every browser).
# Inline styles stay allowed: the page uses many style attributes, and style cannot run code.
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=(), usb=()",
}


_HOST_HEADER_RE = re.compile(r"^(?:[A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?$")


def _csp_for(request) -> str:
    host = request.headers.get("host", "")
    ws = f" ws://{host} wss://{host}" if _HOST_HEADER_RE.match(host) else ""
    return (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        f"connect-src 'self'{ws}; "
        "worker-src 'self'; "
        "manifest-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'self'"
    )


# General API rate limit — sliding window per IP on /api/ (except /metrics, /ws)
_api_hits: dict = {}


_API_RATE_MAX = conf.API_RATE_LIMIT  # req / okno


_API_RATE_WINDOW = 60


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    path = request.url.path
    if _API_RATE_MAX > 0 and path.startswith("/api/") and not path.startswith("/api/webhook"):
        ip = _client_ip(request)
        now = time.time()
        hits = [t for t in _api_hits.get(ip, []) if now - t < _API_RATE_WINDOW]
        if len(hits) >= _API_RATE_MAX:
            return JSONResponse({"error": "rate limited"}, status_code=429)
        hits.append(now)
        _api_hits[ip] = hits
        if len(_api_hits) > 10000:
            # evict only expired windows — must not reset active limits for everyone at once
            cutoff = now - _API_RATE_WINDOW
            for k in [k for k, v in _api_hits.items() if not v or v[-1] < cutoff]:
                del _api_hits[k]
    # CSRF: a state-changing request that carries a login must come from a page of this site.
    if (request.method not in ("GET", "HEAD", "OPTIONS")
            and (request.cookies.get(_AUTH_COOKIE)
                 or (conf.AUTH_TRUST_PROXY_HEADER and request.headers.get(conf.AUTH_TRUST_PROXY_HEADER)))
            and _cross_origin(request)):
        return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
    resp = await call_next(request)
    for k, v in _SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    resp.headers.setdefault("Content-Security-Policy", _csp_for(request))
    return resp


# Request bodies are read into memory and parsed before the route checks anything, so their size is limited here.
BODY_MAX_ANONYMOUS = 1 << 20      # login, webhook
BODY_MAX_LOGGED_IN = 16 << 20     # restore of deleted rows, topology, settings


class _BodyLimit:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        request = Request(scope)
        length = request.headers.get("content-length", "")
        if not length.isdigit() and "transfer-encoding" not in request.headers:
            length = "0"
        limit = BODY_MAX_ANONYMOUS
        if (not length.isdigit() or int(length) > limit) and _is_authed(request):
            limit = BODY_MAX_LOGGED_IN
        too_large = JSONResponse({"error": "request body too large"}, status_code=413,
                                 headers={"Connection": "close"})
        if length.isdigit():
            # the server never delivers more than Content-Length says
            return await (too_large if int(length) > limit else self.inner)(scope, receive, send)
        body = bytearray()                      # chunked: collect it, up to the limit
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return
            body += message.get("body", b"")
            if len(body) > limit:
                return await too_large(scope, receive, send)
            if not message.get("more_body"):
                break
        replay = [{"type": "http.request", "body": bytes(body), "more_body": False}]

        async def again():
            return replay.pop() if replay else await receive()

        await self.inner(scope, again, send)


app.add_middleware(_BodyLimit)     # added last = runs first


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Routers (the order does not matter: no two routes share method + path)
for _router in (public, auth, devices, attacks, webhook, live, data, sniproxy,
                firewall, intel, analytics, reports, services, feed, embed, phone, evaluation, traps, transfer):
    app.include_router(_router.router)



@app.exception_handler(404)
async def not_found(_, __):
    return JSONResponse({"error": "not found"}, status_code=404)


# --- Compatibility ------------------------------------------------------------
# Names that used to be defined in this module and that tests (and anyone who
# imports `app`) still reach as `app.<name>`.
from app_core import (  # noqa: E402,F401
    HOME_LAT, HOME_LON, _AUTH_COOKIE, _PUBLIC_EVENTS, _auto_block_ignored, _client_ip,
    _clients_auth, _direct_from_localhost, _is_https, _local_account_allowed,
    _make_token, _request_role, _revoked_cache, _token_role,
)
from routes.auth import _login_attempts  # noqa: E402,F401
from routes.devices import _NET_SETTINGS_FILE  # noqa: E402,F401
from service_checks import (  # noqa: E402,F401
    _SVC_PATH, _SVC_SETTINGS_PATH, _check_dns, _check_heartbeat, _check_http,
    _check_ping, _check_security, _check_ssl_sync, _check_tcp, _heartbeat_last,
    _load_services, _migrate_domain, _save_services, _store_check_result, _svc_db_history,
    _svc_db_store, _svc_last, _svc_prev_state, _svc_uptime,
)

# Tests patch module globals with monkeypatch.setattr(app, name, value) / mock.patch("app.<name>").
# The moved code reads its own module's copy of such a global, so an assignment
# on this module is mirrored into every module that has the same name.
_MIRRORS = (app_core, runtime, service_checks, analytics, attacks, auth, data, devices,
            firewall, intel, live, public, reports, services, sniproxy, webhook, embed, phone, evaluation, traps, transfer)


class _AppModule(types.ModuleType):
    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        for m in _MIRRORS:
            if name in m.__dict__:
                m.__dict__[name] = value


sys.modules[__name__].__class__ = _AppModule


if __name__ == "__main__":
    import uvicorn
    import netbind
    _tls = {"ssl_certfile": conf.SSL_CERT, "ssl_keyfile": conf.SSL_KEY} if (conf.SSL_CERT and conf.SSL_KEY) else {}
    if bool(conf.SSL_CERT) != bool(conf.SSL_KEY):
        print("[!] [server] ssl_cert and ssl_key must both be set for HTTPS; starting without TLS")
    uvicorn.run("app:app", host=netbind.listen_address(conf.SERVER_HOST), port=conf.SERVER_PORT, reload=False,
                proxy_headers=False, **_tls)   # forwarded headers are read by _client_ip and _is_https only

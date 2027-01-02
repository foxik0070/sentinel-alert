"""Attacks, globe, bans, logs, statistics, metrics and report data."""

import blocklist
import blocks
import conf
import honeypot_watch
import ioc
import mikrotik
import os
import pihole
import proxy_monitor
import sqlite3
import time
from fastapi.responses import JSONResponse, Response
from fastapi import Request
from datetime import datetime, timedelta
from fastapi import APIRouter

import app_core
from app_core import (_START_TIME, _auto_block_ignored, _clients, _is_authed, _is_public_ip, _log_buffer,
                      _proxy_attack_history, _query)


from routes.data import BACKUP_DIR

router = APIRouter()

@router.get("/api/attacks")
def get_attacks(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query(
        "SELECT id, ts, src_ip, dst_port, protocol, country, lat, lon, isp "
        "FROM attacks WHERE lat != 0 OR lon != 0 "
        "ORDER BY id DESC LIMIT ?", (_bounded(limit),),
    )


@router.get("/api/ioc")
def get_ioc(request: Request, days: int = 30, format: str = "json"):
    """Indicators of compromise from the honeypot (addresses, JA3, commands, URLs) for the last `days` days."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if format not in ("json", "csv"):
        return JSONResponse({"error": "format must be json or csv"}, 400)
    days = max(1, min(int(days), 365))
    since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    rows = _query("SELECT ts, src_ip, protocol, payload, country FROM attacks WHERE ts >= ? ORDER BY id DESC LIMIT 200000", (since,))
    data = ioc.build(rows, _is_public_ip, _auto_block_ignored)
    if format == "csv":
        return Response(ioc.to_csv(data), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="sentinel-alert-ioc.csv"'})
    return data


@router.get("/api/globe/places")
def globe_places(request: Request, hours: int = 168):
    """Attacks aggregated per source place (1° grid) for globe windows longer than
    the live 24 h buffer the browser keeps. Mixed timestamp formats ('T' or space)
    are normalised before comparing."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return places(hours)


def places(hours: int) -> dict:
    hours = max(1, min(int(hours), 24 * 30))
    now = datetime.now()
    since = (now - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    hour_ago = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    rows = _query(
        "SELECT src_ip, protocol, country, lat, lon, isp, dst_port, REPLACE(ts,'T',' ') AS t FROM attacks "
        "WHERE ts >= ? AND (lat != 0 OR lon != 0) "
        "UNION ALL "
        "SELECT ip, COALESCE(protocol,'fail2ban'), country, lat, lon, isp, NULL, REPLACE(timestamp,'T',' ') FROM ban_history "
        "WHERE (lat != 0 OR lon != 0) AND REPLACE(timestamp,'T',' ') >= ?", (since.replace(' ', 'T'), since))
    places = {}
    for r in rows:
        try:
            key = (round(float(r["lat"])), round(float(r["lon"])))
        except (TypeError, ValueError):
            continue
        p = places.get(key)
        if p is None:
            p = places[key] = {"lat": r["lat"], "lon": r["lon"], "n": 0, "n1h": 0, "ips": set(),
                               "protos": {}, "last": ""}
        p["n"] += 1
        t = r["t"] or ""
        if t >= hour_ago:
            p["n1h"] += 1
        if r["src_ip"]:
            p["ips"].add(r["src_ip"])
        pr = r["protocol"] or "fail2ban"
        p["protos"][pr] = p["protos"].get(pr, 0) + 1
        if t >= p["last"]:
            p.update(last=t, src_ip=r["src_ip"], protocol=pr, country=r["country"], isp=r["isp"],
                     dst_port=r["dst_port"], lat=r["lat"], lon=r["lon"])
    out = sorted(places.values(), key=lambda p: (p["n1h"], p["n"]), reverse=True)[:300]
    for p in out:
        p["ips"] = sorted(p["ips"])[:200]
    return {"hours": hours, "places": out}


@router.get("/api/bans")
def get_bans(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    bans = _query(
        "SELECT ip, country, lat, lon, isp, timestamp, protocol FROM ban_history "
        "WHERE lat != 0 OR lon != 0 ORDER BY timestamp DESC LIMIT ?", (_bounded(limit),),
    )
    for b in bans:
        b["src_ip"] = b.get("ip")
        b["dst_port"] = b.get("dst_port") or (443 if b.get("protocol") == "https" else 22)
        b["protocol"] = b.get("protocol") or "fail2ban"
    return bans


def _bounded(limit: int) -> int:
    return max(0, min(limit, 50000))       # SQLite reads a negative LIMIT as no limit


COUNTRIES_KEPT = 30                     # seconds
_countries: dict = {}                   # database -> (when, rows)


@router.get("/api/stats/countries")
def stats_countries(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    bad = "LOWER(country) NOT IN ('lan','unknown','invalid','nodb','attack','sentinel','local','internal','?')"
    # asked after every third event of every client: counted over the whole database at most every half minute
    cached = _countries.get(app_core.DB_PATH)
    if cached and time.monotonic() - cached[0] < COUNTRIES_KEPT:
        return cached[1]
    rows = _query(
        f"SELECT country, SUM(hits) AS hits FROM ("
        f"  SELECT country, COUNT(*) AS hits FROM attacks WHERE {bad} GROUP BY country"
        f"  UNION ALL"
        f"  SELECT country, COUNT(*) AS hits FROM ban_history WHERE {bad} GROUP BY country"
        f") GROUP BY country ORDER BY hits DESC LIMIT 20"
    )
    _countries[app_core.DB_PATH] = (time.monotonic(), rows)
    return rows


@router.get("/api/logs")
def get_logs(request: Request, limit: int = 200):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return list(_log_buffer)[-max(1, limit):]


@router.get("/api/blocklist")
def get_blocklist(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"entries": blocklist.get(), "stats": blocklist.stats()}


@router.get("/api/report/data")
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
        "logs":         list(_log_buffer)[-100:],
        "proxy_attacks_24h": list(_proxy_attack_history),
    }


@router.get("/metrics")
def metrics(request: Request):
    """Prometheus exposition — text/plain, without auth (typically behind a reverse proxy)."""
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
        "# HELP sentinel_pihole_instances Configured PiHole instances.",
        "# TYPE sentinel_pihole_instances gauge",
        f"sentinel_pihole_instances {len(ph)}",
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
    lines += _state_metrics()
    return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


def _state_metrics() -> list:
    """Blocking, the trap and the age of the newest backup."""
    now = time.time()
    try:
        active = len(blocks.valid(now))
    except sqlite3.Error:
        active = 0
    try:
        since = (datetime.now() - timedelta(hours=24)).isoformat()
        failed = _query("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'mikrotik_autoblock_fail' AND ts >= ?",
                        (since,))[0]["n"]
    except sqlite3.OperationalError:
        failed = 0
    out = ["# HELP sentinel_blocks Blocked addresses on record, and those waiting for the router.",
           "# TYPE sentinel_blocks gauge",
           f'sentinel_blocks{{state="active"}} {active}',
           f'sentinel_blocks{{state="queued"}} {mikrotik.pending_count()}',
           f'sentinel_blocks{{state="failed_24h"}} {failed}']
    finding = honeypot_watch.finding()
    out += ["# HELP sentinel_honeypot_ok 1 while the trap is on and nothing is wrong with it.",
            "# TYPE sentinel_honeypot_ok gauge",
            f"sentinel_honeypot_ok {int(conf.HONEYPOT_ENABLED and (not finding or finding['status'] == 'ok'))}"]
    try:
        newest = max(os.path.getmtime(os.path.join(BACKUP_DIR, n)) for n in os.listdir(BACKUP_DIR)
                     if n.startswith("alerts-"))
        out += ["# HELP sentinel_backup_age_seconds Age of the newest backup.",
                "# TYPE sentinel_backup_age_seconds gauge",
                f"sentinel_backup_age_seconds {int(now - newest)}"]
    except (OSError, ValueError):       # none yet: no sample rather than a wrong zero
        pass
    return out


@router.get("/api/stats/summary")
def stats_summary(request: Request):
    """Summary bar. Counts honeypot attacks and fail2ban bans together (in work mode
    bans are the only attacks). Today is compared with yesterday up to the same time
    of day — a whole yesterday against a half-finished today always looked like a drop."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return summary()


def summary() -> dict:
    """The numbers of the summary bar; also published over MQTT."""
    now = datetime.now()
    day0 = now.replace(hour=0, minute=0, second=0, microsecond=0)
    since = (min(day0 - timedelta(days=1), now - timedelta(hours=48))).strftime("%Y-%m-%d %H:%M:%S")
    fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S")
    marks = {"day0": fmt(day0), "yday0": fmt(day0 - timedelta(days=1)), "ysame": fmt(now - timedelta(days=1)),
             "h1": fmt(now - timedelta(hours=1)), "h2": fmt(now - timedelta(hours=2)), "h24": fmt(now - timedelta(hours=24)),
             "now": fmt(now), "since": since.replace(' ', 'T'), "day": since[:10]}
    # counted by the database: 48 hours of rows are not carried into Python. The bare date bounds both forms of a
    # ban's time ("T" or a space) and lets an index be used.
    rows = _query(
        "SELECT p, CASE WHEN t >= :h1 THEN country END AS hot, "
        "t >= :day0 AS today, t >= :yday0 AND t < :day0 AS yday, t >= :yday0 AND t < :ysame AS ysame, "
        "t >= :h1 AS last1h, t >= :h2 AND t < :h1 AS prev1h, "
        "CASE WHEN t >= :h24 AND t <= :now THEN (strftime('%s', :now) - strftime('%s', t)) / 3600 END AS ago, "
        "t >= :h24 AS day, COUNT(*) AS n FROM ("
        " SELECT REPLACE(ts,'T',' ') AS t, COALESCE(protocol,'?') AS p, country FROM attacks WHERE ts >= :since "
        " UNION ALL SELECT REPLACE(timestamp,'T',' '), COALESCE(protocol,'fail2ban'), country FROM ban_history "
        " WHERE timestamp >= :day AND REPLACE(timestamp,'T',' ') >= REPLACE(:since,'T',' ')) "
        "GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9", marks)
    today = yday = yday_same = last1h = prev1h = 0
    spark = [0] * 24                      # attacks per hour, oldest first
    vec, hot = {}, {}
    for r in rows:
        n = r["n"]
        today += n * (r["today"] or 0)
        yday += n * (r["yday"] or 0)
        yday_same += n * (r["ysame"] or 0)
        last1h += n * (r["last1h"] or 0)
        prev1h += n * (r["prev1h"] or 0)
        c = r["hot"] or ""
        if c and c not in ("LAN", "Unknown", "?"):
            hot[c] = hot.get(c, 0) + n
        if r["day"]:
            vec[r["p"]] = vec.get(r["p"], 0) + n
            if r["ago"] is not None and 0 <= r["ago"] < 24:
                spark[23 - r["ago"]] += n
    top_vec = max(vec.items(), key=lambda x: x[1]) if vec else (None, 0)
    top_hot = max(hot.items(), key=lambda x: x[1]) if hot else (None, 0)
    dev = _query("SELECT COUNT(*) AS total, COALESCE(SUM(is_online),0) AS online FROM devices")
    devrow = dev[0] if dev else {"total": 0, "online": 0}
    ph = pihole.data_store.get("instances", {})
    primary = next((i for i in ph.values() if i.get("primary") and i.get("connected")),
                   next((i for i in ph.values() if i.get("connected")), None))
    pct = primary.get("stats", {}).get("percent_blocked") if primary else None
    return {
        "attacks_today": today,
        "attacks_yesterday": yday,
        "attacks_yesterday_same_time": yday_same,
        "attacks_last_hour": last1h,
        "attacks_prev_hour": prev1h,
        "spark_24h": spark,
        "top_vector": top_vec[0],
        "top_vector_n": top_vec[1],
        "hot_country": top_hot[0],
        "hot_country_n": top_hot[1],
        "devices_online": devrow["online"],
        "devices_total": devrow["total"],
        "pihole_block_pct": pct,
    }


@router.get("/api/stats/asn")
def stats_asn(request: Request, days: int = 7, limit: int = 12):
    """Top ISP/ASN networks by attack count — frequent botnet sources."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    limit = max(1, min(limit, 50))
    return {"days": days, "rows": stats_asn_rows(days, limit)}


def stats_asn_rows(days: int, limit: int) -> list:
    return _query(
        "SELECT isp, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) "
        "AND isp NOT IN ('','Unknown','Local','Invalid') "
        "GROUP BY isp ORDER BY n DESC LIMIT ?", (f"-{days} day", limit))


@router.get("/api/stats/trends")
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

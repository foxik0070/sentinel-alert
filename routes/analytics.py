"""Analytics routes (graph, anomaly, heatmap, ports, subnets, prediction...)."""

import conf
import os
import sqlite3
from datetime import date, timedelta
from fastapi.responses import JSONResponse
from fastapi import Request
from fastapi import APIRouter

from app_core import DB_PATH, _is_authed, _query


router = APIRouter()

@router.get("/api/analytics/graph")
def analytics_graph(request: Request, days: int = 7, limit: int = 40):
    """Graph of attacker relations: IP/ISP/country nodes, IP→ISP→country edges.
    Reveals coordinated campaigns (several IPs under one ISP/country)."""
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


@router.get("/api/analytics/anomaly")
def analytics_anomaly(request: Request):
    """Statistical anomaly: z-score of the last 10 min against the hourly baseline (7 days)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    recent = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-10 minutes')")[0]["n"]
    # split the last 7 days into 10-min windows → mean and standard deviation
    rows = _query(
        "SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-7 day') "
        "GROUP BY strftime('%Y-%m-%d %H', ts), CAST(strftime('%M', ts) AS INT)/10")
    counts = [r["n"] for r in rows] or [0]
    # Windows without any attack are not in the rows but belong to the baseline, from the first record on.
    span = _query("SELECT (julianday('now','localtime') - julianday(MIN(ts))) * 144 AS n FROM attacks "
                  "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-7 day')")[0]["n"]
    total = max(len(counts), int(span or 0) + 1)
    mean = sum(counts) / total
    var = (sum((c - mean) ** 2 for c in counts) + (total - len(counts)) * mean ** 2) / total
    std = var ** 0.5
    z = (recent - mean) / std if std > 0 else 0.0
    return {"recent_10min": recent, "baseline_mean": round(mean, 1),
            "baseline_std": round(std, 1), "z_score": round(z, 2),
            "anomaly": z >= 3.0}


@router.get("/api/analytics/heatmap")
def analytics_heatmap(request: Request, days: int = 30):
    """Attacks by hour (0-23) × day of week (0=Mon). When attacks arrive."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT CAST(strftime('%w', ts) AS INT) AS dow, "
        "CAST(strftime('%H', ts) AS INT) AS hour, COUNT(*) AS n "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) GROUP BY dow, hour",
        (f"-{days} day",))
    # strftime %w: 0=Sunday → remap to 0=Monday
    grid = [[0] * 24 for _ in range(7)]
    for r in rows:
        if r["dow"] is None or r["hour"] is None:
            continue  # invalid ts format
        dow = (r["dow"] + 6) % 7
        grid[dow][r["hour"]] += r["n"]
    return {"days": days, "grid": grid}


@router.get("/api/analytics/ports")
def analytics_ports(request: Request, days: int = 7, limit: int = 15):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(1, min(days, 90))
    rows = _query(
        "SELECT dst_port, COALESCE(protocol,'?') AS protocol, COUNT(*) AS n "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND dst_port > 0 "
        "GROUP BY dst_port ORDER BY n DESC LIMIT ?", (f"-{days} day", limit))
    return {"rows": rows}


@router.get("/api/analytics/correlation")
def analytics_correlation(request: Request, days: int = 7, limit: int = 20):
    """IPs attacking on several vectors/ports — coordinated attackers."""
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


@router.get("/api/analytics/subnets")
def analytics_subnets(request: Request, days: int = 7, limit: int = 15):
    """Clustering attackers into /24 networks — reveals botnet ranges."""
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


@router.get("/api/analytics/onthisday")
def analytics_onthisday(request: Request):
    """Today vs. the same day last week and a month ago."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    def _cnt(sql):
        return _query(sql)[0]["n"]
    return {
        "today": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime')"),
        "last_week": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime','-7 day')"),
        "last_month": _cnt("SELECT COUNT(*) AS n FROM attacks WHERE date(ts)=date('now','localtime','-1 month')"),
    }


@router.get("/api/analytics/dbstats")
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
    # growth rate: attacks in the last 24h
    growth = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day')")[0]["n"]
    return {"size_bytes": size, "tables": tables, "attacks_per_day": growth,
            "retention_days": conf.DB_RETENTION_DAYS}


@router.get("/api/analytics/prediction")
def analytics_prediction(request: Request, days: int = 14):
    """Simple linear projection of attacks for the next 3 days (moving trend)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    days = max(7, min(days, 60))
    rows = _query(
        "SELECT date(ts) AS day, COUNT(*) AS n FROM attacks "
        "WHERE ts >= date('now','localtime', ?) AND ts < date('now','localtime') "     # today is not over yet
        "GROUP BY day ORDER BY day", (f"-{days} day",))
    seen = {r["day"]: r["n"] for r in rows if r["day"]}
    counts = []
    if seen:                               # a day without attacks counts as zero, from the first recorded one on
        day, today = date.fromisoformat(min(seen)), date.fromisoformat(_query("SELECT date('now','localtime') AS d")[0]["d"])
        while day < today:
            counts.append(seen.get(day.isoformat(), 0))
            day += timedelta(days=1)
    if len(counts) < 3:
        return {"history": counts, "forecast": []}
    # linear regression (least squares)
    n = len(counts)
    xs = list(range(n))
    mx = sum(xs) / n
    my = sum(counts) / n
    denom = sum((x - mx) ** 2 for x in xs) or 1
    slope = sum((xs[i] - mx) * (counts[i] - my) for i in range(n)) / denom
    intercept = my - slope * mx
    forecast = [max(0, round(slope * (n + i) + intercept)) for i in range(3)]
    return {"history": counts, "forecast": forecast, "trend": round(slope, 1)}

"""Threat intelligence, IP enrichment, watchlist, playbooks and feeds."""

import alerts
import asyncio
import geoip
import intel_ext
import playbooks
import threatintel
import trap_sent
from fastapi import Body, Request
from fastapi.responses import JSONResponse, Response
from fastapi import APIRouter
from datetime import datetime
from email.utils import format_datetime

from app_core import _audit, _auto_block_ignored, _client_ip, _has_service_token, _is_authed, _is_public_ip, _query


router = APIRouter()

@router.get("/api/threatintel/status")
def threatintel_status(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return threatintel.stats()


@router.get("/api/ip/{ip}/enrich")
async def ip_enrich(request: Request, ip: str):
    """External lookup (AbuseIPDB/VirusTotal/Shodan/GreyNoise) — configured ones only."""
    if not (_has_service_token(request) or _is_authed(request)):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not _is_public_ip(ip):
        return JSONResponse({"error": "only public addresses"}, status_code=400)
    return await asyncio.to_thread(intel_ext.enrich_all, ip)


@router.post("/api/ip/{ip}/report")
async def ip_report(request: Request, ip: str):
    """Reports an attacker to AbuseIPDB, on the confirmation of an administrator. Sends counts, ports and times only:
    nothing of what the attacker sent and nothing about this network."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not _is_public_ip(ip) or _auto_block_ignored(ip):
        return JSONResponse({"ok": False, "error": "only public addresses that are not excepted"}, status_code=400)
    rows = _query("SELECT protocol, dst_port, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last FROM attacks "
                  "WHERE src_ip = ? AND ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-7 day') "
                  "GROUP BY protocol, dst_port ORDER BY n DESC LIMIT 8", (ip,))
    if not rows:
        return JSONResponse({"ok": False, "error": "no attack of this address in the last 7 days"}, status_code=400)
    categories = {"14"}                                             # port scan
    if any(r["protocol"] == "ssh" for r in rows):
        categories |= {"18", "22"}                                  # brute force, SSH
    first = datetime.fromisoformat(min(r["first"] for r in rows)).astimezone().isoformat(timespec="seconds")
    last = datetime.fromisoformat(max(r["last"] for r in rows)).astimezone().isoformat(timespec="seconds")
    comment = (f"Connections to a honeypot between {first} and {last}: "
               + ", ".join(f"{r['n']}x {r['protocol'] or '?'} port {r['dst_port']}" for r in rows))
    ok, error = await asyncio.to_thread(intel_ext.report_abuse, ip, ",".join(sorted(categories)), comment)
    _audit(_client_ip(request), "abuseipdb_report", ip if ok else f"{ip} failed: {error}")
    return {"ok": ok, "error": error}


@router.get("/feed.xml")
def rss_feed(request: Request):
    """RSS 2.0 feed of recent attacks."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    rows = _query(
        "SELECT ts, src_ip, protocol, country, isp, dst_port FROM attacks "
        "ORDER BY ts DESC LIMIT 40")

    def _esc(v):
        return (str(v).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    def _date(ts):                      # RSS wants RFC 822; stored times are local ISO
        try:
            return f"<pubDate>{format_datetime(datetime.fromisoformat(str(ts)).astimezone())}</pubDate>"
        except ValueError:
            return ""
    items = []
    for r in rows:
        title = f"{(r['protocol'] or '?').upper()} attack from {r['src_ip']} ({r['country']})"
        desc = f"port {r['dst_port']} · {r['isp']}"
        items.append(
            f"<item><title>{_esc(title)}</title>"
            f"<description>{_esc(desc)}</description>"
            f"<guid isPermaLink=\"false\">{_esc(r['src_ip'])}-{_esc(r['ts'])}</guid>"
            f"{_date(r['ts'])}</item>")
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>'
           '<title>Sentinel-Alert — attacks</title>'
           '<description>Recent honeypot/fail2ban attacks</description>'
           '<link>/</link>' + "".join(items) + "</channel></rss>")
    return Response(xml, media_type="application/rss+xml")


@router.get("/alertmanager-rules.yml")
def alertmanager_rules(request: Request):
    """Prometheus alerting rules for /metrics (import into Alertmanager)."""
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
        expr: sentinel_pihole_instances_connected == 0 and sentinel_pihole_instances > 0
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


@router.get("/api/playbooks")
def playbooks_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return playbooks.load_rules()


@router.post("/api/playbooks")
def playbooks_save(request: Request, payload: list = Body(...)):
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not isinstance(payload, list):
        return JSONResponse({"ok": False, "error": "expected list"}, status_code=400)
    try:
        playbooks.check_rules(payload)
    except playbooks.RuleError as e:
        return JSONResponse({"ok": False, "error": str(e), "code": e.code, "rule": e.rule, "field": e.field},
                            status_code=400)
    playbooks.save_rules(payload)
    _audit(_client_ip(request), "playbooks_save", f"{len(payload)} rules")
    return {"ok": True, "count": len(payload)}


@router.post("/api/playbooks/test")
def playbooks_test(request: Request, payload: list = Body(...)):
    """Dry run of the rules over the attacks of the last 24 hours."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        playbooks.check_rules(payload)
    except playbooks.RuleError as e:
        return JSONResponse({"ok": False, "error": str(e), "code": e.code, "rule": e.rule, "field": e.field},
                            status_code=400)
    rows = _query(
        "SELECT src_ip, protocol, country FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-24 hours') ORDER BY id DESC LIMIT 50000")
    known: dict = {}
    for r in rows:
        ip = r["src_ip"]
        if ip not in known:
            known[ip] = (threatintel.is_known_bad(ip), alerts.is_watched(ip))
        r["known_bad"], r["_watched"] = known[ip]
    return {"ok": True, "events": len(rows), "rules": playbooks.dry_run(payload, rows[::-1])}


# ── Watchlist + IP intelligence ───────────────────────────────────────────────
@router.get("/api/watchlist")
def watchlist_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return alerts.load_watchlist()


@router.post("/api/watchlist")
def watchlist_add(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    entry = (payload.get("ip") or "").strip()
    if not entry:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    if not alerts.valid_entry(entry):
        return JSONResponse({"ok": False, "error": "not an address, network or prefix ending with a dot"},
                            status_code=400)
    alerts.save_watchlist(alerts.load_watchlist() + [entry])
    _audit(_client_ip(request), "watchlist_add", entry)
    return {"ok": True, "watchlist": alerts.load_watchlist()}


@router.delete("/api/watchlist/{entry:path}")
def watchlist_del(entry: str, request: Request):
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    items = [i for i in alerts.load_watchlist() if i != entry]
    alerts.save_watchlist(items)
    _audit(_client_ip(request), "watchlist_del", entry)
    return {"ok": True, "watchlist": items}


@router.get("/api/ip/{ip}/intel")
def ip_intel(request: Request, ip: str):
    if not (_has_service_token(request) or _is_authed(request)):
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
    if not (_has_service_token(request) or _is_authed(request, allow_token=False, require_admin=True)):
        recent = [{**r, "payload": trap_sent.masked(r["protocol"], r["payload"])} for r in recent]      # tried passwords
    bans = _query(
        "SELECT COUNT(*) AS n, MAX(timestamp) AS last FROM ban_history WHERE ip=?", (ip,))
    # Reputation score 0-100 (higher = worse): attacks + vectors + bans + threat-intel
    total_atk = sum(p["n"] for p in protos)
    ban_n = (bans[0]["n"] if bans else 0) or 0
    score = min(100, (
        min(50, total_atk)            # attack volume (max 50)
        + len(protos) * 8             # number of vectors
        + min(20, ban_n * 5)          # fail2ban bans
        + (25 if threatintel.is_known_bad(ip) else 0)  # threat-intel feed
    ))
    maze = _query("SELECT first, ts AS last, depth, requests, services, linked FROM webmaze WHERE ip=?", (ip,))
    return {
        "web_maze": maze[0] if maze else None,
        "ip": ip, "lat": lat, "lon": lon, "country": country, "isp": isp,
        "asn": geoip.lookup_asn(ip), "watched": alerts.is_watched(ip),
        "known_bad": threatintel.is_known_bad(ip),
        "reputation": score,
        "protocols": protos, "ports": ports, "recent": recent,
        "bans": bans[0] if bans else {},
        "geo_dbip": geoip.dbip_used(),
    }

"""Numbers of Alert for the phone application of Sentinel, asked by Sentinel with its service token.

A fixed set of small summaries (VIEWS), reading only. Sentinel keeps each for 15-60 s for everybody together. Whatever
comes from an attacker or from a device is shortened text without control characters: names and commands are shown as text.
"""
import re
import time
from datetime import datetime, timedelta

import conf
import geoip
import honeypot_watch
import ioc
import workmode
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app_core import _has_service_token, _query
from routes.attacks import stats_asn_rows, summary
from routes.devices import _load_net_settings
from routes.firewall import blocked_addresses

router = APIRouter()

# C0, C1 and the characters that turn the direction of a text or are not seen
_HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]+")
_NO_COUNTRY = ("", "lan", "unknown", "invalid", "nodb", "attack", "sentinel", "local", "internal", "?")
NEW_DEVICE = 48 * 3600                                  # the same as in 02-devices.js


def _text(v, limit=80) -> str:
    text = _HIDDEN.sub(" ", str(v if v is not None else ""))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _unix(ts):
    """The database holds local time, with a space or a T."""
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp())
    except (ValueError, OverflowError, OSError):
        return None


def _since(**kw) -> str:
    return (datetime.now() - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%S")


def _summary():
    d = summary()
    d.update(top_vector=_text(d["top_vector"]) or None, hot_country=_text(d["hot_country"]) or None,
             work_mode=workmode.is_work(), has_honeypot=bool(conf.HONEYPOT_ENABLED),
             has_devices=bool(conf.SCANNER_ENABLED), geo_dbip=geoip.dbip_used())
    return d


def _stream():
    since = _since(hours=24)
    # With MAX() the other columns are those of the newest row of the group (documented behaviour of SQLite).
    rows = _query(
        "SELECT ip, COUNT(*) AS n, MAX(t) AS last, protocol, port, country, isp FROM ("
        " SELECT src_ip AS ip, REPLACE(ts,'T',' ') AS t, protocol, dst_port AS port, country, isp FROM attacks WHERE ts >= ?"
        " UNION ALL SELECT ip, REPLACE(timestamp,'T',' '), COALESCE(protocol,'fail2ban'), NULL, country, isp FROM ban_history"
        " WHERE REPLACE(timestamp,'T',' ') >= ?) WHERE ip != '' GROUP BY ip ORDER BY last DESC LIMIT 100",
        (since, since.replace("T", " ")))
    blocked, known = blocked_addresses()
    return {"hours": 24, "blocked_known": known, "rows": [
        {"ip": _text(r["ip"], 45), "last": _unix(r["last"]), "n": r["n"], "protocol": _text(r["protocol"], 20), "port": r["port"],
         "country": _text(r["country"], 60), "isp": _text(r["isp"]), "blocked": known and r["ip"] in blocked} for r in rows]}


def _countries():
    marks = ",".join("?" * len(_NO_COUNTRY))
    rows = _query(
        "SELECT country, COUNT(*) AS n FROM (SELECT country FROM attacks WHERE ts >= ? UNION ALL "
        "SELECT country FROM ban_history WHERE REPLACE(timestamp,'T',' ') >= ?) "
        f"WHERE LOWER(country) NOT IN ({marks}) GROUP BY country ORDER BY n DESC LIMIT 20",
        (_since(days=7), _since(days=7).replace("T", " "), *_NO_COUNTRY))
    return {"days": 7, "rows": [{"country": _text(r["country"], 60), "n": r["n"]} for r in rows]}


def _asn():
    return {"days": 7, "rows": [{"isp": _text(r["isp"]), "n": r["n"], "ips": r["ips"]} for r in stats_asn_rows(7, 12)]}


def _trends():
    days, today = 30, datetime.now().date()
    first = today - timedelta(days=days - 1)
    per_day = {(first + timedelta(days=i)).isoformat(): {"attacks": 0, "bans": 0} for i in range(days)}
    protocols = {}
    for r in _query("SELECT SUBSTR(ts,1,10) AS day, protocol, COUNT(*) AS n FROM attacks WHERE ts >= ? GROUP BY day, protocol",
                    (first.isoformat(),)):
        if r["day"] in per_day:
            per_day[r["day"]]["attacks"] += r["n"]
            p = _text(r["protocol"] or "?", 20)
            protocols[p] = protocols.get(p, 0) + r["n"]
    for r in _query("SELECT SUBSTR(timestamp,1,10) AS day, COUNT(*) AS n FROM ban_history WHERE timestamp >= ? GROUP BY day",
                    (first.isoformat(),)):
        if r["day"] in per_day:
            per_day[r["day"]]["bans"] = r["n"]
    before = _query("SELECT COUNT(*) AS n FROM attacks WHERE ts >= ? AND ts < ?",
                    ((first - timedelta(days=days)).isoformat(), first.isoformat()))[0]["n"]
    return {"days": days, "total": sum(d["attacks"] for d in per_day.values()), "total_previous": before,
            "per_day": [{"day": day, **n} for day, n in per_day.items()],
            "protocols": [{"protocol": p, "n": n} for p, n in sorted(protocols.items(), key=lambda x: -x[1])]}


def _honeypot():
    state = honeypot_watch._load()
    where, names = honeypot_watch._where()
    services = _query(f"SELECT protocol, dst_port AS port, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM attacks "
                      f"WHERE {where} AND ts >= ? GROUP BY protocol, dst_port ORDER BY n DESC LIMIT 20",
                      (*names, _since(hours=24)))
    commands = {}
    for r in _query("SELECT ts, src_ip, country, protocol, payload FROM attacks WHERE ts >= ? AND payload LIKE '[%cmd=%' "
                    "ORDER BY ts DESC LIMIT 300", (_since(days=7),)):
        for entry in ioc._entries(r["payload"]):
            command = _text(entry[4:].strip(), 200) if entry.startswith("cmd=") else ""
            if not command:
                continue
            if command in commands:
                commands[command]["n"] += 1
            elif len(commands) < 30:
                commands[command] = {"command": command, "n": 1, "last": _unix(r["ts"]), "ip": _text(r["src_ip"], 45),
                                     "country": _text(r["country"], 60), "protocol": _text(r["protocol"], 20)}
    on = bool(conf.HONEYPOT_ENABLED)
    return {"enabled": on, "hours": 24, "days": 7, "last_event": _unix(honeypot_watch.last_event()),
            "state": "off" if not on else "undelivered" if state.get("delivery") else "silent" if state.get("silent_since") else "ok",
            "services": [{**r, "protocol": _text(r["protocol"], 20)} for r in services], "commands": list(commands.values())}


def _devices():
    settings, now = _load_net_settings().get("devices", {}), time.time()
    rows = _query("SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_online FROM devices "
                  "ORDER BY is_online DESC, last_seen DESC")
    out = []
    for r in rows[:500]:
        own = settings.get(str(r["mac"]).lower()) or {}
        first = _unix(r["first_seen"])
        out.append({"name": _text(own.get("hostname") or r["hostname"], 60), "ip": _text(r["ip"], 45), "vendor": _text(r["vendor"], 60),
                    "online": bool(r["is_online"]), "last_seen": _unix(r["last_seen"]),
                    "new": bool(first and now - first < NEW_DEVICE and not own.get("known") and own.get("notify_new", True))})
    return {"total": len(rows), "online": sum(1 for r in rows if r["is_online"]), "rows": out}


VIEWS = {"summary": _summary, "stream": _stream, "countries": _countries, "asn": _asn, "trends": _trends,
         "honeypot": _honeypot, "devices": _devices}


@router.get("/api/phone/{name}")
def phone_view(request: Request, name: str):
    if not _has_service_token(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if name not in VIEWS:
        return JSONResponse({"error": "unknown view"}, 404)
    return VIEWS[name]()

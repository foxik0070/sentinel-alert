"""Numbers of Alert for the phone application of Sentinel, asked by Sentinel with its service token.

A fixed set of small summaries (VIEWS), reading only. Sentinel keeps each for 15-60 s for everybody together. Whatever
comes from an attacker or from a device is shortened text without control characters: names and commands are shown as text.
The views of the trap in detail (TRAP) have parameters from a fixed list and give what was typed whole, as it was recorded;
the application shows characters that are not seen as their number.
"""
import hashlib
import ipaddress
import json
import re
import sqlite3
import threading
import time
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta
from itertools import islice
from statistics import median

import conf
import geoip
import honeypot
import honeypot_ipc
import honeypot_watch
import ioc
import service_checks
import trap_sent
import workmode
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import app_core
from app_core import _has_service_token, _query
from routes.attacks import stats_asn_rows, summary
from routes.devices import _load_net_settings
from routes.firewall import blocked_addresses

router = APIRouter()

# C0, C1 and the characters that turn the direction of a text or are not seen
_HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff]+")
_ADDRESS = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F]{0,4}|[^\s@]+@[^\s@]+")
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


def _places():
    """Where the attacks of the last 24 h came from, for a globe: country code, position rounded to a degree and a count.
    Never an address: one address of a country is used only to look its code up and does not leave this function."""
    marks = ",".join("?" * len(_NO_COUNTRY))
    rows = _query(
        "SELECT COUNT(*) AS n, AVG(lat) AS lat, AVG(lon) AS lon, MAX(ip) AS ip FROM ("
        " SELECT country, lat, lon, src_ip AS ip FROM attacks WHERE ts >= ? UNION ALL "
        " SELECT country, lat, lon, ip FROM ban_history WHERE REPLACE(timestamp,'T',' ') >= ?) "
        f"WHERE LOWER(country) NOT IN ({marks}) AND (lat != 0 OR lon != 0) GROUP BY country ORDER BY n DESC LIMIT 40",
        (_since(hours=24), _since(hours=24).replace("T", " "), *_NO_COUNTRY))
    out = []
    for r in rows:
        code = geoip.lookup_country_code(r["ip"])
        if code:                                        # without the city database there is no code and no point
            out.append({"code": code, "lat": round(r["lat"]), "lon": round(r["lon"]), "n": r["n"]})
    return {"hours": 24, "rows": out}


def _service_name(svc, number) -> str:
    """The name of a watched service without any address: one that was never named carries its target or host."""
    name = str(svc.get("name") or "")
    if not name or name in (svc.get("target"), svc.get("host"), svc.get("id")) or "://" in name:
        return f"{str(svc.get('type') or 'service').upper()} {number}"
    return _text(_ADDRESS.sub("…", name), 40)


def _services():
    """The watched services that have been checked: name, state, since when it fails, uptime. No target, host or message."""
    out = []
    for number, svc in enumerate(service_checks._load_services(), 1):
        if not svc.get("enabled", True):
            continue
        h = service_checks._svc_overview(svc["id"])
        last = h.get("last_check_db")
        if not last:                                    # never checked: neither up nor down
            continue
        up = last["status"] == "up"
        out.append({"name": _service_name(svc, number), "state": "up" if up else "down", "since": None if up else h.get("down_since"),
                    "uptime_24h": h.get("uptime_24h"), "uptime_30d": h.get("uptime_30d")})
    return {"rows": out[:200]}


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


def _state():
    on, state = bool(conf.HONEYPOT_ENABLED), honeypot_watch._load()
    return {"enabled": on, "last_event": _unix(honeypot_watch.last_event()),
            "state": "off" if not on else "undelivered" if state.get("delivery") else "silent" if state.get("silent_since") else "ok"}


def _honeypot():
    where, names = honeypot_watch._where()
    services = _query(f"SELECT protocol, dst_port AS port, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM attacks "
                      f"WHERE {where} AND ts >= ? GROUP BY protocol, dst_port ORDER BY n DESC LIMIT 20",
                      (*names, _since(hours=24)))
    commands = {}
    for r in _query("SELECT ts, src_ip, country, protocol, payload FROM attacks WHERE ts >= ? AND protocol = 'ssh' AND payload LIKE '[%cmd=%' "
                    "ORDER BY ts DESC LIMIT 300", (_since(days=7),)):
        for entry in ioc._entries(r["payload"]):
            command = _text(trap_sent.command(entry[4:].strip()), 200) if entry.startswith("cmd=") else ""
            if not command:
                continue
            if command in commands:
                commands[command]["n"] += 1
            elif len(commands) < 30:
                commands[command] = {"command": command, "n": 1, "last": _unix(r["ts"]), "ip": _text(r["src_ip"], 45),
                                     "country": _text(r["country"], 60), "protocol": _text(r["protocol"], 20)}
    return {**_state(), "hours": 24, "days": 7,
            "services": [{**r, "protocol": _text(r["protocol"], 20)} for r in services], "commands": list(commands.values())}


PERIODS = (1, 7, 30, 90)
KINDS = {"ssh": "remote", "telnet": "remote", "rdp": "remote", "vnc": "remote", "smb": "files", "ftp": "files", "http": "web",
         "mysql": "databases", "redis": "databases", "smtp": "mail", "minecraft": "games"}         # anything else is "other"
NAMES = {"ssh": "login=", "http": "basic=", "mysql": "mysql_user=", "minecraft": "mc_user="}       # entries with a tried name
_FTP_NAME = re.compile(r"^USER (\S{1,64})", re.M | re.I)
COMMANDS = ("ssh",)                                     # only the SSH trap answers commands; of the others see trap_sent.py
MAX_CMD, MAX_CMDS = 300, 50                             # the same as in ssh_trap.py, which needs asyncssh
PAGE, TOP, COURSE = 50, 50, 20                          # rows of one answer; COURSE = sessions of a player
KEEP_S, KEEP_MAX = 120, 2                               # a reading of all records stays a moment for the next page

_kept = {}                                              # what was read -> (monotonic time, result)
_kept_lock = threading.Lock()


def _periods() -> list:
    return [d for d in PERIODS if d <= conf.DB_RETENTION_DAYS] or [PERIODS[0]]


def _slots(p) -> tuple:
    """(days, starts of its parts): the last 24 hours by the hour, longer periods by the day, today included."""
    days = min(int(p.get("days", 1)), _periods()[-1])
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    if days == 1:
        return days, [now - timedelta(hours=h) for h in range(23, -1, -1)]
    return days, [now.replace(hour=0) - timedelta(days=d) for d in range(days - 1, -1, -1)]


def _rows(sql, params=()):
    """Row by row: a long period has too many of them to hold at once."""
    with closing(sqlite3.connect(app_core.DB_PATH)) as conn:
        yield from conn.execute(sql, params)


def _forget() -> None:
    for key in [k for k, (at, _) in _kept.items() if time.monotonic() - at >= KEEP_S]:
        del _kept[key]


def _forget_later() -> None:
    with _kept_lock:
        _forget()


def _reading(key, read):
    """The result of `read`, kept for a moment. One reading at a time; whoever comes meanwhile gets its result."""
    with _kept_lock:
        _forget()
        if key not in _kept:
            got = read()
            while len(_kept) >= KEEP_MAX:
                del _kept[next(iter(_kept))]
            _kept[key] = (time.monotonic(), got)
            timer = threading.Timer(KEEP_S + 1, _forget_later)
            timer.daemon = True
            timer.start()
        return _kept[key][1]


def _has_game() -> bool:
    return bool(conf.HONEYPOT_ENABLED and conf.HONEYPOT_MAZE)


def _by_slot(slots, columns, where, params):
    """(start, row) for every part of the period. Addresses come joined by the database: that is much cheaper than a row for each."""
    for start, end in zip(slots, [*slots[1:], slots[-1] + timedelta(days=1)]):
        for row in _rows(f"SELECT {columns} FROM attacks WHERE ts >= ? AND ts < ? AND {where}", (start.isoformat(), end.isoformat(), *params)):
            yield start, row


def _trap(p):
    days, slots = _slots(p)
    where, names = honeypot_watch._where()
    services, kinds, series = {}, {}, {at: {} for at in slots}
    for start, (protocol, port, n, ips) in _by_slot(slots, "protocol, dst_port, COUNT(*), GROUP_CONCAT(src_ip)", where + " GROUP BY protocol, dst_port", names):
        kind, ips = KINDS.get(protocol, "other"), set((ips or "").split(","))
        series[start][kind] = series[start].get(kind, 0) + n
        for box, key in ((services, protocol), (kinds, kind)):
            e = box.setdefault(key, {"n": 0, "ips": set(), "ports": set()})
            e["n"] += n
            e["ips"] |= ips
            e["ports"].add(port)

    def by_number(box):
        return sorted(box.items(), key=lambda x: -x[1]["n"])
    return {**_state(), "days": days, "periods": _periods(), "game": _has_game(),
            "series": [{"t": int(at.timestamp()), "kinds": k} for at, k in series.items()],
            "kinds": [{"kind": k, "n": e["n"], "ips": len(e["ips"])} for k, e in by_number(kinds)],
            "services": [{"protocol": s, "kind": KINDS.get(s, "other"), "ports": sorted(x for x in e["ports"] if x is not None),
                          "n": e["n"], "ips": len(e["ips"])} for s, e in by_number(services)]}


def _names(service, start) -> Counter:
    """The names somebody tried, never the password behind them. They stand at the beginning of a record."""
    out, mark = Counter(), NAMES.get(service)
    if not mark and service != "ftp":
        return out
    for payload, in _rows("SELECT SUBSTR(payload, 1, 300) FROM attacks WHERE ts >= ? AND protocol = ? AND " + honeypot_watch.NOT_DEMO, (start.isoformat(), service)):
        if service == "ftp":
            m = _FTP_NAME.search(payload)
            name = m.group(1) if m else ""
        else:
            name = next((e[len(mark):] for e in _entries(payload) if e.startswith(mark)), "")
            if service in ("ssh", "http"):              # without ":" nobody knows whether it is a name
                name = name.partition(":")[0] if ":" in name else ""
        if name.strip():
            out[trap_sent.name(name.strip())] += 1
    return out


def _entries(payload) -> list:
    """The bracket part of a record, the same as ioc._entries but fast enough for hundreds of thousands of them."""
    if not payload or payload[0] != "[":
        return []
    return payload[1:].partition("] ")[0].replace("]\u00a0", "] ").split(" | ")


def _commands(payload) -> list:
    return [c for c in (e[4:].strip() for e in _entries(payload) if e.startswith("cmd=")) if c]


def _read_sent(service, start) -> dict:
    """The same for a service without commands: requests, lines, logins, under trap_sent.key()."""
    sent, cut_sessions = {}, 0
    # Most records come again and again word for word: each is read once.
    for payload, n, first, last in _rows("SELECT payload, COUNT(*), MIN(ts), MAX(ts) FROM attacks WHERE ts >= ? AND protocol = ? "
                                         "AND " + honeypot_watch.NOT_DEMO + " GROUP BY payload", (start.isoformat(), service)):
        items = trap_sent.items(service, payload)
        full = len(payload or "") >= honeypot.MAX_SESSION
        cut_sessions += n if full else 0
        for i, item in enumerate(items, 1):
            e = sent.setdefault(trap_sent.key(item), [0, first, last, item["cut"]])
            e[0] += n
            e[1], e[2] = min(e[1], first), max(e[2], last)
            e[3] = e[3] or full and i == len(items)
    return {"cut_sessions": cut_sessions, "commands": sorted(sent.items(), key=lambda x: x[1][2], reverse=True)}


def _read_commands(service, start) -> dict:
    commands, cut_sessions = {}, 0
    if service not in COMMANDS:
        return _read_sent(service, start)
    for ts, payload in _rows("SELECT ts, payload FROM attacks WHERE ts >= ? AND protocol = ? AND INSTR(payload, 'cmd=') > 0 ORDER BY ts",
                             (start.isoformat(), service)):
        typed = _commands(payload)
        full = len(payload) >= honeypot.MAX_SESSION         # the end of the record is missing
        cut_sessions += bool(typed) and (full or len(typed) >= MAX_CMDS)
        for i, c in enumerate(typed, 1):
            e = commands.get(c)
            if e is None:
                e = commands[c] = [0, ts, ts, len(c) >= MAX_CMD]
            e[0] += 1
            e[2] = ts
            if full and i == len(typed):
                e[3] = True
    return {"cut_sessions": cut_sessions, "commands": sorted(commands.items(), key=lambda x: x[1][2], reverse=True)}


def _typed(p) -> tuple:
    """(days, start, commands) of the asked service."""
    days, slots = _slots(p)
    return days, slots[0], _reading(("commands", p["service"], days), lambda: _read_commands(p["service"], slots[0]))


def _origin(ip) -> dict:
    """Country and network as recorded with the last attack of the address."""
    r = _query("SELECT country, isp FROM attacks WHERE id = (SELECT MAX(id) FROM attacks WHERE src_ip = ?)", (ip,))
    return {"country": _text(r[0]["country"], 60), "isp": _text(r[0]["isp"])} if r else {"country": "", "isp": ""}


def _trap_service(p):
    days, slots = _slots(p)
    service = p["service"] if p["service"] in honeypot_ipc._ports() else ""      # one this trap does not have is an empty one
    series, ips = {at: (0, 0) for at in slots}, Counter()
    for start, (n, joined) in _by_slot(slots, "COUNT(*), GROUP_CONCAT(src_ip)", "protocol = ? AND " + honeypot_watch.NOT_DEMO, (service,)):
        found = Counter((joined or "").split(",")) if n else {}
        series[start] = (n, len(found))
        ips.update(found)
    blocked, known = blocked_addresses()
    names = _names(service, slots[0])
    top = sorted(ips.items(), key=lambda x: (-x[1], x[0]))[:TOP]
    times = {ip: (first, last) for ip, first, last in _rows(
        f"SELECT src_ip, MIN(ts), MAX(ts) FROM attacks WHERE ts >= ? AND protocol = ? AND src_ip IN ({','.join('?' * len(top))}) GROUP BY src_ip",
        (slots[0].isoformat(), service, *(ip for ip, _ in top)))}
    addresses = [{"ip": _text(ip, 45), "n": n, "first": _unix(times[ip][0]), "last": _unix(times[ip][1]), "blocked": known and ip in blocked, **_origin(ip)}
                 for ip, n in top if ip in times]
    return {"days": days, "service": p["service"], "n": sum(ips.values()), "ips": len(ips), "blocked_known": known,
            "series": [{"t": int(at.timestamp()), "n": n, "ips": who} for at, (n, who) in series.items()], "addresses": addresses,
            "names_total": len(names), "names": [{"name": k, "n": n} for k, n in names.most_common(TOP)], "commands": service in COMMANDS,
            "sent": bool(service) and service not in COMMANDS}


def _command_id(command) -> str:
    return hashlib.sha256(command.encode()).hexdigest()[:16]


def _shown(service, command) -> dict:
    """A command, or what was sent instead of one: its kind, text and named parts."""
    if service in COMMANDS:
        return {"command": trap_sent.command(command)}
    kind, text, fields = json.loads(command)
    return {"command": text, "kind": kind, "fields": [{"name": n, "text": v} for n, v in fields]}


def _trap_commands(p):
    """Every command of the period, the newest first, as long as the trap has recorded it."""
    days, _, d = _typed(p)
    page, total = int(p.get("page", 1)), len(d["commands"])
    return {"days": days, "service": p["service"], "page": page, "total": total, "more": page * PAGE < total,
            "max_chars": MAX_CMD, "max_commands": MAX_CMDS, "max_record": honeypot.MAX_SESSION, "max_body": trap_sent.MAX_BODY,
            "cut_sessions": d["cut_sessions"],
            "rows": [{"id": _command_id(c), **_shown(p["service"], c), "n": n, "first": _unix(first), "last": _unix(last), "cut": cut}
                     for c, (n, first, last, cut) in d["commands"][(page - 1) * PAGE:page * PAGE]]}


def _trap_command(p):
    """Who typed one command and when, the newest first."""
    days, _, d = _typed(p)
    page = int(p.get("page", 1))
    out = {"days": days, "service": p["service"], "page": page, "command": None, "more": False, "rows": []}
    found = next((x for x in d["commands"] if _command_id(x[0]) == p["id"]), None)
    if not found:
        return out
    command, (n, first, last, cut) = found
    blocked, known = blocked_addresses()

    ssh = p["service"] in COMMANDS                      # any other text has to be read again to be found
    also, params = (" AND INSTR(payload, ?) > 0", ["cmd=" + command.replace("] ", "]\u00a0")]) if ssh else ("", [])

    seen = {}

    def in_record(payload):
        """(how many times, user agent) in one record."""
        if ssh:
            return _commands(payload).count(command), ""
        got = seen.get(mark := hash(payload))
        if got is None:
            same = [i for i in trap_sent.items(p["service"], payload) if trap_sent.key(i) == command]
            got = seen[mark] = len(same), same[0]["agent"] if same else ""
        return got

    def sessions():
        left = n
        for ts, ip, country, isp, payload in _rows(
                "SELECT ts, src_ip, country, isp, payload FROM attacks WHERE ts >= ? AND ts <= ? AND protocol = ? AND " + honeypot_watch.NOT_DEMO
                + also + " ORDER BY ts DESC", (first, last, p["service"], *params)):
            times, agent = in_record(payload)
            if times:                                   # not only a part of a longer one
                yield {"ip": _text(ip, 45), "at": _unix(ts), "n": times, "country": _text(country, 60), "isp": _text(isp),
                       "blocked": known and ip in blocked, **({"agent": agent} if agent else {})}
                left -= times
                if left <= 0:                           # all of them were found, the older records need no reading
                    return
    rows = list(islice(sessions(), (page - 1) * PAGE, page * PAGE + 1))
    return {**out, **_shown(p["service"], command), "n": n, "first": _unix(first), "last": _unix(last), "cut": cut, "blocked_known": known,
            "more": len(rows) > PAGE, "rows": rows[:PAGE]}


# ---- the decoy game (maze.py) ----
_GAME = re.compile(r"(yes|no)|(?:yes:)?([1-9])/(\d{1,5})")
_RECOVER = re.compile(r"(?:GET|POST) /recover(?:/([a-z]{0,8}))?[? ]")
_DIRECTIONS = {"n": "north", "s": "south", "e": "east", "w": "west"}


def _game_entry(protocol, payload):
    """(group, level, moves) of one session: group "yes" finds the game, "no" is the control one, "" came over the web.
    Level is None when this address has not played. None = nothing about the game."""
    head, end, text = payload.partition("] ")           # inside the bracket part this pair is never kept, see _persist
    last = head[1:].rsplit(" | ", 1)[-1] if end and head[:1] == "[" else ""
    m = _GAME.fullmatch(last[5:]) if last.startswith("maze=") else None
    if not m or protocol == "http" and not _RECOVER.match(text):
        return None
    group = "" if protocol == "http" else m.group(1) or "yes"
    return group, m.group(2) and int(m.group(2)), int(m.group(3) or 0)


def _read_game(start) -> dict:
    found, control, players = set(), set(), {}
    for ts, ip, protocol, payload in _rows("SELECT ts, src_ip, protocol, payload FROM attacks WHERE ts >= ? AND protocol IN ('ssh', 'http') "
                                           "AND INSTR(payload, 'maze=') > 0 ORDER BY ts", (start.isoformat(),)):
        entry = _game_entry(protocol, payload)
        if not entry:
            continue
        group, level, moves = entry
        if group:
            (found if group == "yes" else control).add(ip)
        if level is None:
            continue
        e = players.setdefault(ip, {"ip": ip, "level": 0, "moves": 0, "counter": 0, "first": ts, "last": ts, "sessions": 0})
        # The trap counts all moves of an address together, and from zero after its restart.
        e["moves"] += moves - e["counter"] if moves >= e["counter"] else moves
        e.update(counter=moves, level=max(e["level"], level), last=ts, sessions=e["sessions"] + 1)
    for ip, e in players.items():
        e["group"] = "yes" if ip in found else "no" if ip in control else ""
    return {"found": len(found), "played": sum(e["group"] == "yes" for e in players.values()), "control": len(control),
            "players": sorted(players.values(), key=lambda e: (-e["level"], -e["moves"], e["ip"]))}


def _game(p) -> tuple:
    days, slots = _slots(p)
    return days, slots[0], _reading(("game", days), lambda: _read_game(slots[0]))


def _levels(players, shown=3) -> list:
    """Players by the furthest level, from level 1 on. The richer game has five (four vaults and the endless one), the plain
    one three; `shown` levels are listed even when empty, a further one only once somebody reached it."""
    return [sum(e["level"] == n for e in players) for n in range(1, max([shown] + [e["level"] for e in players]) + 1)]


def _player(e, known, blocked) -> dict:
    return {"ip": _text(e["ip"], 45), "level": e["level"], "moves": e["moves"], "sessions": e["sessions"], "group": e["group"],
            "first": _unix(e["first"]), "last": _unix(e["last"]), "blocked": known and e["ip"] in blocked, **_origin(e["ip"])}


def _trap_game(p):
    """The numbers of the game and its players, the furthest first."""
    days, start, d = _game(p)
    page, players = int(p.get("page", 1)), d["players"]
    blocked, known = blocked_addresses()
    return {"enabled": _has_game(), "share": max(0, min(100, conf.HONEYPOT_MAZE_SHARE)) if conf.HONEYPOT_SSH_CAPTURE else 0,
            "days": days, "periods": _periods(), "found": d["found"], "passed": d["found"] - d["played"], "control": d["control"],
            "played": len(players), "played_found": d["played"], "levels": _levels(players),
            "moves": sum(e["moves"] for e in players), "moves_median": round(median(e["moves"] for e in players)) if players else 0,
            "tokens": _query("SELECT COUNT(*) AS n FROM decoy_tokens WHERE ts >= ?", (start.isoformat(),))[0]["n"],
            "page": page, "more": page * PAGE < len(players), "blocked_known": known,
            "rows": [_player(e, known, blocked) for e in players[(page - 1) * PAGE:page * PAGE]]}


def _steps(ts, ip) -> list:
    """The single moves of one SSH session, kept since 2026.12.092."""
    end, out = _unix(ts), []
    for row in _query("SELECT moves FROM maze_moves WHERE src_ip = ? AND ts = ? LIMIT 1", (ip, ts)):
        for before, way, level, wall in re.findall(r"(\d+)([nsew])(\d)(!?)", row["moves"]):
            out.append({"at": end - int(before), "way": _DIRECTIONS[way], "level": int(level), "wall": bool(wall)})
    return out


def _trap_player(p):
    """The course of one player: the sessions in order, with what was typed and the moves."""
    days, start, d = _game(p)
    page, ip = int(p.get("page", 1)), str(ipaddress.ip_address(p["ip"]))
    blocked, known = blocked_addresses()
    player = next((e for e in d["players"] if e["ip"] == ip), None)
    if not player:
        return {"days": days, "ip": ip, "player": None, "page": page, "more": False, "rows": []}

    def sessions():
        for ts, protocol, payload in _rows("SELECT ts, protocol, payload FROM attacks WHERE src_ip = ? AND ts >= ? AND protocol IN ('ssh', 'http') "
                                           "AND INSTR(payload, 'maze=') > 0 ORDER BY ts", (ip, start.isoformat())):
            entry = _game_entry(protocol, payload)
            if not entry:
                continue
            if protocol == "http":                      # one request is one move; what follows "?" may be a token
                typed = [("/recover/" + (_RECOVER.match(payload.partition("] ")[2]).group(1) or "")).rstrip("/")]
            else:
                typed = _commands(payload)
            if typed or entry[1]:
                yield ts, {"at": _unix(ts), "protocol": protocol, "level": entry[1], "moves": entry[2], "commands": typed,
                           "cut": len(typed) >= MAX_CMDS or any(len(c) >= MAX_CMD for c in typed)}
    rows = list(islice(sessions(), (page - 1) * COURSE, page * COURSE + 1))
    return {"days": days, "ip": ip, "player": _player(player, known, blocked), "blocked_known": known, "page": page, "more": len(rows) > COURSE,
            "max_commands": MAX_CMDS, "rows": [{**r, "steps": _steps(ts, ip) if r["protocol"] == "ssh" else []} for ts, r in rows[:COURSE]]}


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


def _trap_eval(p):
    """Classes of the sessions, the notice experiment and the game (routes/evaluation.py)."""
    from routes import evaluation                       # it reads with the helpers of this module
    return evaluation.report(int(p.get("days", 7)))


def _trap_all(p):
    """The traps in detail (trapstats.py); raw=1 = with what the attackers typed, Sentinel asks it for its administrators."""
    import trapstats                                    # it reads with the helpers of this module
    return trapstats.overview(int(p.get("days", 7)), p.get("trap", ""), "raw" in p)


def _trap_sources(p):
    import trapstats
    return trapstats.sources(int(p.get("days", 7)), p.get("trap", ""), int(p.get("page", 1)), "all" in p, "raw" in p)


def _trap_source(p):
    import trapstats
    return trapstats.source(p["ip"], int(p.get("days", 7)), int(p.get("page", 1)), "raw" in p)


VIEWS = {"summary": _summary, "stream": _stream, "countries": _countries, "asn": _asn, "trends": _trends,
         "honeypot": _honeypot, "devices": _devices, "places": _places, "services": _services}
TRAP = {"trap": (_trap, ("days",)), "trap-service": (_trap_service, ("days", "service")),
        "trap-commands": (_trap_commands, ("days", "service", "page")), "trap-command": (_trap_command, ("days", "service", "id", "page")),
        "trap-game": (_trap_game, ("days", "page")), "trap-player": (_trap_player, ("days", "ip", "page")), "trap-eval": (_trap_eval, ("days",)),
        "traps-overview": (_trap_all, ("days", "trap", "raw")), "traps-sources": (_trap_sources, ("days", "trap", "page", "all", "raw")),
        "traps-source": (_trap_source, ("days", "ip", "page", "raw"))}
_PARAMS = {"days": "|".join(map(str, PERIODS)), "service": "[a-z][a-z0-9-]{0,19}", "page": "[1-9][0-9]{0,3}", "id": "[0-9a-f]{16}",
           "ip": "[0-9a-f.:]{2,45}", "trap": "[a-z][a-z0-9-]{0,19}", "raw": "1", "all": "1"}
_NEEDED = {"service", "id", "ip"}


def _params(request, allowed):
    """The parameters of a view of the trap; None when one is unknown, given twice, missing or not from its list."""
    given = request.query_params.multi_items()
    p = dict(given)
    if len(p) != len(given) or not set(p) <= set(allowed) or not _NEEDED & set(allowed) <= set(p):
        return None
    if not all(re.fullmatch(_PARAMS[k], v) for k, v in p.items()):
        return None
    try:
        ipaddress.ip_address(p.get("ip", "192.0.2.1"))
    except ValueError:
        return None
    return p


@router.get("/api/phone/{name}")
def phone_view(request: Request, name: str):
    if not _has_service_token(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if name in TRAP:
        view, allowed = TRAP[name]
        p = _params(request, allowed)
        return JSONResponse({"error": "bad parameters"}, 400) if p is None else view(p)
    if name not in VIEWS:
        return JSONResponse({"error": "unknown view"}, 404)
    return VIEWS[name]()

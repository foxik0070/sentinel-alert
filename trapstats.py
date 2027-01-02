"""The traps in detail: what came to each, what was tried, how far it got and what became of it.

Reading only: nothing here writes to the database or changes what a trap does. Used by the web interface
(routes/traps.py) and, through routes/phone.py, by Sentinel with its service token. Values typed by an attacker
(names, passwords, commands, paths, texts) leave this module only when `raw` is asked for: the caller decides who
may see them. Everything is text without control characters, the pages escape it once more.
"""
import ipaddress
import re
import sqlite3
import threading
import time
from collections import Counter
from datetime import date, timedelta

import blocks
import conf
import honeypot_watch
from app_core import _query
from routes import phone
from routes.evaluation import echoes_ai
from routes.firewall import blocked_addresses

STEPS = ("connected", "sent", "login", "commands", "game", "leaked")   # the furthest one counts
CONNECTED, SENT, LOGIN, COMMANDS, GAME, LEAKED = range(6)
MAX_ROWS = 300_000          # newest records read for one period
MAX_KEYS = 20_000           # of one top list; the rarest half is dropped beyond it
TOP = 25
PAGE, EVENTS, EXPORT = 50, 30, 2000
TEXT = 1000                 # characters of one recorded text
COUNTRIES = 8               # of the flow, the rest is "" (others)
FILTERS = ("webmaze", "game")                   # besides the protocols of the honeypot
KEEP_S, KEEP_MAX = 300, 3                       # readings of a period kept in memory
_kept, _lock = {}, threading.Lock()

_REQUEST = re.compile(r"([A-Z]{3,8}) (/[^ ?\r\n]*)")
_FTP = re.compile(r"^(USER|PASS) ([^\r\n]{1,64})", re.M | re.I)
_BLOCKS = ("mikrotik_block", "mikrotik_autoblock", "playbook_block", "threatintel_autoblock", "mikrotik_unblock")


def _bump(counter, key, n=1):
    counter[key] += n
    if len(counter) > MAX_KEYS:
        for k, _ in counter.most_common()[MAX_KEYS // 2:]:
            del counter[k]


def parse(protocol, payload) -> dict:
    """One record: step, logins, commands, request, groups of the experiments, the text that was sent."""
    payload = payload or ""
    entries = phone._entries(payload)
    text = payload.partition("] ")[2] if payload[:1] == "[" else payload
    e = {"step": CONNECTED, "logins": [], "commands": [], "path": "", "method": "", "text": text, "agent": "",
         "notice": "", "game": "", "echo_ai": False}
    for entry in entries:
        name, _, value = entry.partition("=")
        if name == "cmd":
            if value.strip() and protocol == "ssh":         # only the SSH trap answers commands
                e["commands"].append(value.strip())
        elif name in ("login", "basic"):
            user, colon, password = value.partition(":")
            if colon and (user or password):
                e["logins"].append((user, password))
        elif name in ("mysql_user", "mc_user") and value:
            e["logins"].append((value, None))
        elif name in ("ua", "ssh"):
            e["agent"] = value
        elif name == "notice":
            e["notice"] = value
    # the marks of the decoy game and of the web maze are the last entry the trap itself writes
    last = entries[-1] if entries else ""
    if protocol == "http" and last.startswith("web_maze="):
        e["step"] = LEAKED if ", linked " in last else GAME if not last.startswith("web_maze=depth 0,") else SENT
        e["game"] = last[9:]
    entry = phone._game_entry(protocol, payload)
    if entry:
        group, level, moves = entry
        e["game"] = ("level %d, %d moves" % (level, moves)) if level else ("offered" if group == "yes" else "control")
        if level:
            e["step"] = max(e["step"], GAME)
    if protocol == "ftp":
        found = {m.group(1).upper(): m.group(2).strip() for m in _FTP.finditer(text)}
        if found.get("USER"):
            e["logins"].append((found["USER"], found.get("PASS")))
    if protocol == "http":
        m = _REQUEST.match(text)
        if m:
            e["method"], e["path"] = m.group(1), m.group(2)
    if e["commands"]:
        e["step"] = max(e["step"], COMMANDS)
        e["echo_ai"] = echoes_ai(e["commands"])
    elif e["logins"]:
        e["step"] = max(e["step"], LOGIN)
    elif text.strip() and text != "demo":
        e["step"] = max(e["step"], SENT)
    return e


def _where(trap, names):
    """(condition, parameters) of the records of the honeypot, of one trap when asked for."""
    where, params = honeypot_watch._where()
    if trap == "webmaze":
        where, params = where + " AND protocol = 'http' AND INSTR(payload, 'web_maze=') > 0", params
    elif trap == "game":
        where += " AND protocol IN ('ssh', 'http') AND (INSTR(payload, '| maze=') > 0 OR INSTR(payload, '[maze=') > 0)"
    elif trap:
        where, params = where + " AND protocol = ?", [*params, trap if trap in names else ""]
    return where, list(params)


def _names() -> list:
    return honeypot_watch._where()[1]


def _token_ips(since) -> Counter:
    return Counter(r["src_ip"] for r in _query("SELECT src_ip FROM decoy_tokens WHERE ts >= ?", (since,)))


def _read(days, trap) -> dict:
    days, slots = phone._slots({"days": days})
    since = slots[0].isoformat()
    names = _names()
    where, params = _where(trap, names)
    width = 13 if days == 1 else 10
    slot_of = {at.isoformat()[:width]: i for i, at in enumerate(slots)}

    # counted by the database: exact however many records there are
    series = {}
    for r in _query(f"SELECT REPLACE(SUBSTR(ts, 1, {width}), ' ', 'T') AS slot, protocol, COUNT(*) AS n FROM attacks "
                    f"WHERE ts >= ? AND {where} GROUP BY slot, protocol", (since, *params)):
        if r["slot"] in slot_of:
            series.setdefault(r["protocol"], [0] * len(slots))[slot_of[r["slot"]]] += r["n"]
    before = None
    if days * 2 <= conf.DB_RETENTION_DAYS:        # else the earlier period is no longer whole
        earlier = (slots[0] - (slots[-1] - slots[0]) - (slots[1] - slots[0] if len(slots) > 1 else timedelta(days=1))).isoformat()
        before = {r["protocol"]: r["n"] for r in _query(
            f"SELECT protocol, COUNT(*) AS n FROM attacks WHERE ts >= ? AND ts < ? AND {where} GROUP BY protocol",
            (earlier, since, *params))}

    heat = [[0] * 24 for _ in range(7)]
    for r in _query(f"SELECT SUBSTR(ts, 1, 10) AS day, SUBSTR(ts, 12, 2) AS hour, COUNT(*) AS n FROM attacks WHERE ts >= ? AND {where} "
                    "GROUP BY day, hour", (since, *params)):
        try:
            heat[date.fromisoformat(r["day"]).weekday()][int(r["hour"])] += r["n"]
        except (ValueError, TypeError, IndexError):
            pass

    sources, pairs = {}, {}
    per = {}                                    # protocol -> [logins, sessions with commands]
    tops = {k: Counter() for k in ("users", "passwords", "commands", "paths")}
    countries, networks = Counter(), Counter()
    notice = {g: {"sessions": 0, "with_commands": 0, "echo_ai": 0, "ips": set()} for g in ("yes", "no")}
    played, parsed = [], {}
    # The database puts together what one source sent word for word again: one row of the answer stands for all of them.
    for ip, protocol, payload, n, first, last, country, isp in phone._rows(
            "SELECT src_ip, protocol, payload, COUNT(*), MIN(ts), MAX(ts), country, isp FROM ("
            f"SELECT src_ip, protocol, payload, ts, country, isp FROM attacks WHERE ts >= ? AND {where} ORDER BY ts DESC LIMIT ?"
            ") GROUP BY src_ip, protocol, payload", (since, *params, MAX_ROWS)):
        first, last = str(first).replace(" ", "T"), str(last).replace(" ", "T")
        key = (protocol, payload)
        known = parsed.get(key)
        if known is None:
            e = parse(protocol, payload)
            e["text"] = ""                      # not needed here, and it would be the largest part of the memory
            entry = phone._game_entry(protocol, payload) if e["game"] and not e["game"].startswith("depth ") else None
            known = (e, entry)
            if len(parsed) < MAX_KEYS:
                parsed[key] = known
        e, entry = known
        s = sources.get(ip)
        if s is None:
            s = sources[ip] = {"country": "", "isp": "", "first": first, "last": "", "n": 0, "step": 0,
                               "traps": set(), "logins": 0, "commands": 0, "echo_ai": False}
        if last >= s["last"]:                   # the newest record counts for the country and network
            s.update(country=country or "", isp=isp or "", last=last)
        s["first"] = min(s["first"], first)
        s["n"] += n
        s["step"] = max(s["step"], e["step"])
        s["traps"].add(protocol)
        s["logins"] += n * len(e["logins"])
        s["commands"] += n * len(e["commands"])
        s["echo_ai"] = s["echo_ai"] or e["echo_ai"]
        pairs[ip, protocol] = max(pairs.get((ip, protocol), 0), e["step"])
        p = per.setdefault(protocol, [0, 0])
        p[0] += n * len(e["logins"])
        p[1] += n * bool(e["commands"])
        for user, password in e["logins"]:
            if user:
                _bump(tops["users"], user, n)
            if password:
                _bump(tops["passwords"], password, n)
        for command in e["commands"]:
            _bump(tops["commands"], command, n)
        if e["path"]:
            _bump(tops["paths"], e["path"], n)
        countries[country or ""] += n
        networks[isp or ""] += n
        if e["notice"] in notice:
            g = notice[e["notice"]]
            g["sessions"] += n
            g["with_commands"] += n * bool(e["commands"])
            g["echo_ai"] += n * e["echo_ai"]
            g["ips"].add(ip)
        if entry:
            played.append((first, ip, entry, n))
    cut = sum(s["n"] for s in sources.values()) >= MAX_ROWS

    tokens = _token_ips(since)
    for ip in tokens:
        if ip in sources:
            sources[ip]["step"] = LEAKED
            pairs[ip, "http"] = LEAKED
    return {"days": days, "slots": [int(at.timestamp()) for at in slots], "series": series, "before": before,
            "sources": sources, "pairs": pairs, "per": per, "tops": tops, "countries": countries, "networks": networks,
            "heat": heat, "notice": notice, "tokens": tokens, "cut": cut, "since": since,
            "webmaze": _webmaze(since) if trap in ("", "webmaze", "http") else None,
            "game": _game(played) if trap in ("", "game", "ssh", "http") else None}


def _webmaze(since) -> dict:
    depths = (("0", 0, 0), ("1", 1, 1), ("2-5", 2, 5), ("6-20", 6, 20), ("21-100", 21, 100), ("100+", 101, 1 << 30))
    out = {"sources": 0, "requests": 0, "deepest": 0, "linked": 0, "depths": {d[0]: 0 for d in depths}, "services": Counter()}
    for r in _query("SELECT depth, requests, services, linked FROM webmaze WHERE ts >= ?", (since,)):
        depth = r["depth"] or 0
        out["sources"] += 1
        out["requests"] += r["requests"] or 0
        out["deepest"] = max(out["deepest"], depth)
        out["linked"] += bool(r["linked"])
        out["depths"][next(name for name, low, high in depths if low <= depth <= high)] += 1
        out["services"].update((r["services"] or "").split())
    out["depths"] = [{"name": k, "n": n} for k, n in out["depths"].items()]
    out["services"] = [{"name": phone._text(k, 12), "n": n} for k, n in out["services"].most_common()]
    return out


def _game(played) -> dict:
    """The numbers of the SSH game from (time, address, (group, level, moves), sessions), as routes/phone.py counts them."""
    found, control, players = set(), set(), {}
    for _, ip, (group, level, moves), n in sorted(played, key=lambda x: x[0]):
        if group:
            (found if group == "yes" else control).add(ip)
        if level is None:
            continue
        e = players.setdefault(ip, {"level": 0, "moves": 0, "counter": 0})
        # the trap counts all moves of an address together, and from zero after its restart
        e["moves"] += moves - e["counter"] if moves >= e["counter"] else moves
        e.update(counter=moves, level=max(e["level"], level))
    return {"found": len(found), "control": len(control), "played": len(players), "played_found": len(found & set(players)),
            "levels": phone._levels(list(players.values())), "moves": sum(e["moves"] for e in players.values())}


def _reading(days, trap) -> dict:
    """The result of one reading, kept for a while: one reading at a time, whoever comes meanwhile gets its result."""
    with _lock:
        now = time.monotonic()
        for key in [k for k, (at, _) in _kept.items() if now - at >= KEEP_S]:
            del _kept[key]
        if (days, trap) not in _kept:
            got = _read(days, trap)
            while len(_kept) >= KEEP_MAX:
                del _kept[next(iter(_kept))]
            _kept[days, trap] = (time.monotonic(), got)
        return _kept[days, trap][1]


# ---- what became of a source ----

def _audit_rows(sql, params) -> list:
    """The journal is created by its first entry, an installation may not have it yet."""
    try:
        return _query(sql, params)
    except sqlite3.OperationalError:
        return []


def _blocked() -> tuple:
    """(blocked now, blocked at some time, is the router's list known)."""
    router, known = blocked_addresses()
    now = set(router if known else ()) | {b["ip"] for b in blocks.valid()}
    ever = {r["ip"] for r in _query("SELECT DISTINCT ip FROM ban_history")}
    for r in _audit_rows("SELECT detail FROM audit_log WHERE action IN (?,?,?,?)", _BLOCKS[:4]):
        ever.add(str(r["detail"] or "").split(" ")[0])
    return now, ever, known


def _outcome(ip, now, ever) -> str:
    return "blocked" if ip in now else "earlier" if ip in ever else "open"


# ---- views ----

def _top(counter) -> list:
    return [{"name": phone._text(k, 200), "n": n} for k, n in counter.most_common(TOP)]


def overview(days, trap="", raw=False) -> dict:
    d = _reading(days, trap)
    now, ever, known = _blocked()
    sources = d["sources"]
    ips_of = Counter(protocol for _, protocol in d["pairs"])
    traps = [{"trap": phone._text(p, 20), "n": sum(s), "ips": ips_of[p], "prev": None if d["before"] is None else d["before"].get(p, 0),
              "logins": d["per"].get(p, [0, 0])[0], "sessions_with_commands": d["per"].get(p, [0, 0])[1], "series": s}
             for p, s in sorted(d["series"].items(), key=lambda x: -sum(x[1]))]
    kinds = {}
    for p, s in d["series"].items():
        row = kinds.setdefault(phone.KINDS.get(p, "other"), [0] * len(s))
        for i, n in enumerate(s):
            row[i] += n

    def by_ips(counter, field):
        ips = Counter(s[field] for s in sources.values())
        return [{"name": phone._text(k, 80), "n": n, "ips": ips[k]} for k, n in counter.most_common(TOP)]

    top_countries = [k for k, _ in Counter(s["country"] for s in sources.values()).most_common(COUNTRIES)]
    flow = Counter()
    for (ip, protocol), step in d["pairs"].items():
        country = sources[ip]["country"]
        flow[phone._text(country, 60) if country in top_countries else "", phone._text(protocol, 20), STEPS[step],
             _outcome(ip, now, ever)] += 1
    steps = Counter(s["step"] for s in sources.values())
    notice = {k: {**{f: v[f] for f in ("sessions", "with_commands", "echo_ai")}, "addresses": len(v["ips"])} for k, v in d["notice"].items()}
    out = {"days": d["days"], "periods": phone._periods(), "trap": trap, "filters": _names() + list(FILTERS), "raw": bool(raw),
           "cut": d["cut"], "max_rows": MAX_ROWS, "blocked_known": known, "slots": d["slots"],
           "totals": {"n": sum(t["n"] for t in traps), "ips": len(sources),
                      "prev": None if d["before"] is None else sum(d["before"].values()),
                      "logins": sum(p[0] for p in d["per"].values()), "sessions_with_commands": sum(p[1] for p in d["per"].values()),
                      "countries": len([c for c in d["countries"] if c]), "blocked": sum(ip in now for ip in sources),
                      "tokens": sum(d["tokens"].values()), "token_ips": len(d["tokens"]), "echo_ai": sum(s["echo_ai"] for s in sources.values())},
           "traps": traps, "kinds": [{"kind": k, "series": s} for k, s in sorted(kinds.items(), key=lambda x: -sum(x[1]))],
           "heat": d["heat"], "countries": by_ips(d["countries"], "country"), "networks": by_ips(d["networks"], "isp"),
           "funnel": [{"step": name, "ips": steps[i]} for i, name in enumerate(STEPS)],
           "flow": [{"country": c, "trap": p, "step": s, "outcome": o, "n": n} for (c, p, s, o), n in sorted(flow.items())],
           "webmaze": d["webmaze"], "game": d["game"], "notice": notice,
           "notice_share": max(0, min(100, conf.HONEYPOT_NOTICE_SHARE)) if conf.HONEYPOT_NOTICE else 0}
    if raw:
        out["top"] = {k: _top(v) for k, v in d["tops"].items()}
    return out


def sources(days, trap="", page=1, everything=False, raw=False) -> dict:
    d = _reading(days, trap)
    now, ever, known = _blocked()
    order = sorted(d["sources"].items(), key=lambda x: (-x[1]["step"], -x[1]["n"], x[0]))
    size, page = (EXPORT, 1) if everything else (PAGE, page)
    rows = [{"ip": phone._text(ip, 45), "country": phone._text(s["country"], 60), "isp": phone._text(s["isp"]), "n": s["n"],
             "first": phone._unix(s["first"]), "last": phone._unix(s["last"]), "traps": [phone._text(p, 20) for p in sorted(s["traps"])],
             "step": STEPS[s["step"]], "logins": s["logins"], "commands": s["commands"], "echo_ai": s["echo_ai"],
             "outcome": _outcome(ip, now, ever)} for ip, s in order[(page - 1) * size:page * size]]
    return {"days": d["days"], "trap": trap, "page": page, "total": len(order), "more": page * size < len(order),
            "blocked_known": known, "raw": bool(raw), "rows": rows}


def _marks(ip, since) -> list:
    """What was done about the source, and what it did outside the records of the traps."""
    marks = []
    for r in _audit_rows("SELECT ts, action, detail FROM audit_log WHERE action IN (?,?,?,?,?) AND (detail = ? OR detail LIKE ?) "
                    "AND ts >= ? ORDER BY ts DESC LIMIT 100", (*_BLOCKS, ip, ip + " %", since)):
        marks.append({"at": phone._unix(r["ts"]), "kind": "unblocked" if r["action"] == "mikrotik_unblock" else "blocked",
                      "detail": phone._text(r["action"] + " " + str(r["detail"])[len(ip):], 80).strip()})
    for r in _query("SELECT timestamp, protocol FROM ban_history WHERE ip = ? AND timestamp >= ? ORDER BY timestamp DESC LIMIT 100",
                    (ip, since)):
        marks.append({"at": phone._unix(r["timestamp"]), "kind": "ban", "detail": phone._text(r["protocol"] or "fail2ban", 20)})
    for r in _query("SELECT ts FROM decoy_tokens WHERE src_ip = ? AND ts >= ? ORDER BY ts DESC LIMIT 100", (ip, since)):
        marks.append({"at": phone._unix(r["ts"]), "kind": "token", "detail": ""})
    return marks


def source(ip, days, page=1, raw=False) -> dict:
    """Everything one address did in the period, the newest first."""
    ip = str(ipaddress.ip_address(ip))
    days, slots = phone._slots({"days": days})
    since = slots[0].isoformat()
    where, params = honeypot_watch._where()
    args = (ip, since, *params)
    per = _query(f"SELECT protocol, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last FROM attacks WHERE src_ip = ? AND ts >= ? AND {where} "
                 "GROUP BY protocol ORDER BY n DESC", args)
    tops = {k: Counter() for k in ("users", "passwords", "commands", "paths")}
    step, logins, commands, echo = 0, 0, 0, False
    for protocol, payload, n in phone._rows(f"SELECT protocol, payload, COUNT(*) FROM attacks WHERE src_ip = ? AND ts >= ? AND {where} "
                                            "GROUP BY protocol, payload", args):
        e = parse(protocol, payload)
        step, echo = max(step, e["step"]), echo or e["echo_ai"]
        logins += n * len(e["logins"])
        commands += n * len(e["commands"])
        for user, password in e["logins"]:
            if user:
                _bump(tops["users"], user, n)
            if password:
                _bump(tops["passwords"], password, n)
        for command in e["commands"]:
            _bump(tops["commands"], command, n)
        if e["path"]:
            _bump(tops["paths"], e["path"], n)
    events = []
    for ts, protocol, port, payload in phone._rows(
            f"SELECT ts, protocol, dst_port, payload FROM attacks WHERE src_ip = ? AND ts >= ? AND {where} ORDER BY ts DESC LIMIT ? OFFSET ?",
            (*args, EVENTS, (page - 1) * EVENTS)):
        e = parse(protocol, payload)
        row = {"at": phone._unix(ts), "trap": phone._text(protocol, 20), "port": port, "step": STEPS[e["step"]],
               "logins": len(e["logins"]), "commands": len(e["commands"]), "notice": e["notice"] if e["notice"] in ("yes", "no") else "",
               "game": phone._text(e["game"], 200), "echo_ai": e["echo_ai"]}
        if raw:
            row.update(tries=[{"user": phone._text(u, 60), "password": None if p is None else phone._text(p, 80)} for u, p in e["logins"][:5]],
                       typed=[phone._text(c, 300) for c in e["commands"][:50]],
                       request=phone._text((e["method"] + " " + e["path"]).strip(), 300), agent=phone._text(e["agent"], 120),
                       text=phone._text(e["text"], TEXT), cut=len(e["text"]) > TEXT)
        events.append(row)
    now, ever, known = _blocked()
    if _token_ips(since)[ip]:
        step = LEAKED
    block = next((b for b in blocks.valid() if b["ip"] == ip), None)
    maze = _query("SELECT first, ts, depth, requests, services, linked FROM webmaze WHERE ip = ?", (ip,))
    total = sum(r["n"] for r in per)
    origin = phone._origin(ip)
    out = {"days": days, "ip": ip, **origin, "raw": bool(raw), "blocked_known": known, "outcome": _outcome(ip, now, ever),
           "block": block and {"since": int(block["added"] or 0), "until": int(block["until"] or 0), "comment": phone._text(block["comment"], 80)},
           "n": total, "step": STEPS[step], "logins": logins, "commands": commands, "echo_ai": echo,
           "first": min((phone._unix(r["first"]) for r in per if phone._unix(r["first"])), default=None),
           "last": max((phone._unix(r["last"]) for r in per if phone._unix(r["last"])), default=None),
           "traps": [{"trap": phone._text(r["protocol"], 20), "n": r["n"]} for r in per],
           "webmaze": maze and {"first": phone._unix(maze[0]["first"]), "last": phone._unix(maze[0]["ts"]), "depth": maze[0]["depth"],
                                "requests": maze[0]["requests"], "services": phone._text(maze[0]["services"], 100).split(),
                                "linked": phone._text(maze[0]["linked"], 250).split()} or None,
           "marks": _marks(ip, since), "page": page, "more": page * EVENTS < total, "events": events}
    if raw:
        out["top"] = {k: _top(v) for k, v in tops.items()}
    return out

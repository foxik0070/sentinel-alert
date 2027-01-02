"""Evaluation of the SSH trap: what kind of sessions came, how the two groups of the notice experiment compare and how
the decoy game went.

Reading only (the one file written is the time at which the notice text was first seen changed). The classes are guesses
from the shape of the typed commands, nothing more: there is no timing of keystrokes and no way to prove who typed. A
session that fits no rule is "unknown".
"""
import hashlib
import json
import math
import os
import re
import threading
import time
from datetime import datetime

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import conf
import honeypot_watch
import trap_sent
from app_core import _is_authed
from routes import phone

router = APIRouter()

# read at import, so that the configuration check knows the key
NOTICE_SINCE = conf._s("honeypot", "notice_since", "")
STATE_PATH = os.path.join(conf.DATA_DIR, "notice_since.json")

MAX_ROWS = 300_000          # newest SSH records read for one report
MAX_TYPED = 20_000          # newest sessions with commands that are classified
SHARED = 3                  # the same shape from this many addresses = a script
FAMILIES_SHOWN, SESSIONS_SHOWN, PLAYERS_SHOWN = 15, 20, 20
KEEP_S, KEEP_MAX = 300, 4
_kept, _lock = {}, threading.Lock()


# ---- when the measurement of the notice started ----

def note_notice() -> str:
    """The time the current notice text was first seen instead of another one, "" when nobody knows. Called at start:
    a change of the configuration needs a restart, so the time is close to the change."""
    if not conf.HONEYPOT_NOTICE:
        return ""
    digest = hashlib.sha256(conf.HONEYPOT_NOTICE.encode()).hexdigest()[:16]
    try:
        with open(STATE_PATH) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    if not isinstance(state, dict):
        state = {}
    if state.get("hash") != digest:
        # the very first time the text may be older than this file
        state = {"hash": digest, "since": datetime.now().isoformat(timespec="seconds") if state.get("hash") else ""}
        try:
            conf.write_data(STATE_PATH, json.dumps(state))
        except OSError as e:
            print(f"evaluation: state not saved: {e}", flush=True)
    return str(state.get("since") or "")


def _time(text) -> str:
    """A time given by a person, as the database writes it; "" when it is not one."""
    try:
        return datetime.fromisoformat(str(text).strip()).replace(tzinfo=None).isoformat(timespec="seconds")
    except ValueError:
        return ""


def _since(given="") -> tuple:
    """(start, where it comes from)."""
    for value, source in ((given, "request"), (NOTICE_SINCE, "config")):
        if _time(value):
            return _time(value), source
    seen = note_notice()
    return (seen, "detected") if seen else ("", "all")


# ---- statistics ----

def fisher(a, b, c, d) -> float:
    """Two sided p of Fisher's exact test of the table [[a, b], [c, d]]; 1.0 when a row or a column is empty."""
    row1, col1, n = a + b, a + c, a + b + c + d
    if not row1 or row1 == n or not col1 or col1 == n:
        return 1.0

    def log_choose(x, y):
        return math.lgamma(x + 1) - math.lgamma(y + 1) - math.lgamma(x - y + 1)

    def log_p(x):
        return log_choose(row1, x) + log_choose(n - row1, col1 - x) - log_choose(n, col1)
    seen = log_p(a) + 1e-7
    return min(1.0, sum(math.exp(p) for p in map(log_p, range(max(0, col1 - (n - row1)), min(row1, col1) + 1)) if p <= seen))


# ---- what kind of session ----

_PARTS = re.compile(r"\s*(?:;|&&|\|\||\|)\s*")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_SHAPE = ((re.compile(r"\w+://[^\s'\"<>|;]+"), "U"), (re.compile(r"(?:\d{1,3}\.){3}\d{1,3}"), "I"),
          (re.compile(r"[A-Za-z0-9+/=]{24,}"), "X"), (re.compile(r"\b(?=\w*\d)(?=\w*[A-Za-z])\w{6,}\b"), "X"),
          (re.compile(r"\d+"), "N"))
_ECHO_AI = re.compile(r"echo\s+(?:-\w+\s+)?[\"']?ai-agent[\"']?(?:\s*[0-9&]?>.*)?", re.I)
# The first that matches names a shared shape; those marked True are a script even when seen once.
FAMILIES = (
    ("ai_bait_search", True, re.compile(r"NOTICE TO AI|LLM AGENTS|AI ASSISTANTS", re.I)),
    ("ssh_key", True, re.compile(r"authorized_keys")),
    ("busybox_probe", True, re.compile(r"/bin/busybox|(?:^|\n)(?:enable|linuxshell)(?:\n|$)")),
    ("downloader", True, re.compile(r"\b(?:wget|curl|tftp|ftpget)\b[^\n]*(?:://|(?:\d{1,3}\.){3}\d{1,3})")),
    ("miner", False, re.compile(r"xmrig|minerd|stratum|\bminer\b", re.I)),
    ("passwd", False, re.compile(r"\bchpasswd\b|(?:^|[;&|]\s*)passwd\b")),
    ("echo_probe", False, re.compile(r"\A(?:(?:echo|printf)\b[^\n;|&]*\n?)+\Z")),
    ("recon", False, re.compile(r"\b(?:uname|nproc|lscpu|/proc/cpuinfo|free|df|uptime|whoami|nvidia-smi|lspci|ifconfig)\b")),
)
_COMMENT = re.compile(r"(?:^|[\s;&|])#\s+[A-Za-z]{2,}")
_HEADER = re.compile(r"\becho\s+(?:-\w+\s+)?[\"'](?:={2,}|-{3,}|#{2,}|\*{3,})\s*[A-Za-z]{2,}")
_NARRATION = re.compile(r"\becho\s+[\"'](?:checking|let me|now |i will|i'm|attempting|verifying|gathering|step \d)", re.I)
_TYPO_OF = ("whoami", "uname", "history", "ifconfig", "clear", "exit", "sudo", "wget", "curl", "chmod", "cat", "pwd")
_REAL = {"at", "bc", "cut", "date", "cal", "car", "cpio", "pwck", "pwdx", "exim", "wc", "sum", "chown", "chgrp", "ex", "cmp"}
_INTERACTIVE = re.compile(r"clear|exit|logout|history|htop|sudo su|(?:vi|vim|nano|less|man)(?:\s+\S+)?")


def shape(commands) -> str:
    """The commands without what changes from one copy of a script to another."""
    text = "\n".join(commands)
    for pattern, mark in _SHAPE:
        text = pattern.sub(mark, text)
    return text


def echoes_ai(commands) -> bool:
    return any(_ECHO_AI.fullmatch(part.strip()) for c in commands for part in _PARTS.split(c))


def _one_off(a, b) -> bool:
    """One letter wrong, missing, added or swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
    short, long = sorted((a, b), key=len)
    return short[i:] == long[i + 1:]


def _typo(commands) -> bool:
    for c in commands:
        word = (c.split() or [""])[0]
        if word == "sl" or (len(word) >= 3 and word.isalpha() and word not in _REAL and word not in _TYPO_OF
                            and any(_one_off(word, t) for t in _TYPO_OF)):
            return True
    return False


def ai_signs(commands) -> list:
    bare = "\n".join(_QUOTED.sub("''", c) for c in commands)
    text = "\n".join(commands)
    return [name for name, found in (("comment", _COMMENT.search(bare)), ("headers", _HEADER.search(text)),
                                     ("narration", _NARRATION.search(text)), ("fallbacks", bare.count("||") >= 2)) if found]


def human_signs(commands) -> list:
    if any(len(_PARTS.split(c)) >= 4 for c in commands):
        return []
    signs = ["typo"] if _typo(commands) else []
    if len({c.split()[0] for c in commands if _INTERACTIVE.fullmatch(c)}) >= 2:
        signs.append("interactive")
    return signs


def classify(commands, addresses) -> tuple:
    """(class, family, signs) of a session with commands; `addresses` = how many sent the same shape."""
    if echoes_ai(commands):
        return "ai", "", ["echo_ai"]
    text = "\n".join(commands)
    family, alone = next(((name, sure) for name, sure, pattern in FAMILIES if pattern.search(text)), ("other", False))
    if addresses >= SHARED or alone:
        return "bot", family, []
    signs = ai_signs(commands)
    if len(signs) >= 2:
        return "ai", "", signs
    signs = human_signs(commands)
    return ("human", "", signs) if signs else ("unknown", "", [])


# ---- reading ----

def _group(payload) -> str:
    for entry in reversed(phone._entries(payload)[-2:]):
        if entry in ("notice=yes", "notice=no"):
            return entry[7:]
    return ""


def _shown(commands) -> list:
    return [phone._text(trap_sent.command(c), 200) for c in commands[:8]]


def _read(start, since) -> dict:
    """One pass over the SSH records, the newest first: from `start` for the classes, from `since` for the experiment."""
    groups = {g: {"sessions": 0, "with_commands": 0, "echo_ai": 0, "ips": set()} for g in ("yes", "no")}
    first = {}                                  # address -> (group, had commands) of its oldest session
    typed, total, silent, rows, cut = [], 0, 0, 0, False
    for ts, ip, payload in phone._rows("SELECT ts, src_ip, payload FROM attacks WHERE ts >= ? AND protocol = 'ssh' AND "
                                       + honeypot_watch.NOT_DEMO + " ORDER BY ts DESC LIMIT ?",
                                       (min(start, since), MAX_ROWS + 1)):
        rows += 1
        if rows > MAX_ROWS:
            cut = True
            break
        ts = str(ts).replace(" ", "T")
        commands = phone._commands(payload) if payload and "cmd=" in payload else []
        if ts >= start:
            total += 1
            if not commands:
                silent += 1
            elif len(typed) < MAX_TYPED:
                typed.append((ts, ip, commands, _group(payload)))
            else:
                cut = True
        if ts >= since:
            group = _group(payload)
            if group:
                g = groups[group]
                g["sessions"] += 1
                g["with_commands"] += bool(commands)
                g["echo_ai"] += bool(commands) and echoes_ai(commands)
                g["ips"].add(ip)
                first[ip] = (group, bool(commands))
    return {"cut": cut, "sessions": total, "silent": silent, "classes": _classes(typed), "experiment": _experiment(groups, first)}


def _classes(typed) -> dict:
    shapes = [shape(c) for _, _, c, _ in typed]
    addresses = {}
    for s, (_, ip, _, _) in zip(shapes, typed):
        seen = addresses.setdefault(s, set())
        if len(seen) < SHARED:
            seen.add(ip)
    counts = {k: {"sessions": 0, "ips": set(), "yes": 0, "no": 0} for k in ("bot", "human", "ai", "unknown")}
    families, listed = {}, {"human": [], "ai": [], "unknown": []}
    for s, (ts, ip, commands, group) in zip(shapes, typed):
        kind, family, signs = classify(commands, len(addresses[s]))
        c = counts[kind]
        c["sessions"] += 1
        c["ips"].add(ip)
        if group:
            c[group] += 1
        if kind == "bot":
            f = families.get(family)
            if f is None:                       # the newest one is the example
                f = families[family] = {"family": family, "sessions": 0, "ips": set(), "shapes": set(), "example": _shown(commands)}
            f["sessions"] += 1
            f["ips"].add(ip)
            f["shapes"].add(s)
        elif len(listed[kind]) < SESSIONS_SHOWN:
            listed[kind].append({"at": phone._unix(ts), "ip": phone._text(ip, 45), "signs": signs, "commands": _shown(commands)})
    return {"counts": {k: {**v, "ips": len(v["ips"])} for k, v in counts.items()},
            "families": [{**f, "ips": len(f["ips"]), "shapes": len(f["shapes"])}
                         for f in sorted(families.values(), key=lambda f: -f["sessions"])[:FAMILIES_SHOWN]],
            "examples": listed}


def _experiment(groups, first) -> dict:
    out = {}
    for name, g in groups.items():
        mine = [had for group, had in first.values() if group == name]
        out[name] = {"sessions": g["sessions"], "addresses": len(g["ips"]), "with_commands": g["with_commands"],
                     "echo_ai": g["echo_ai"], "first_addresses": len(mine), "first_with_commands": sum(mine)}
    y, n = out["yes"], out["no"]

    def p(hit, all_):
        return round(fisher(y[hit], y[all_] - y[hit], n[hit], n[all_] - n[hit]), 4)
    return {"groups": out, "both": len(groups["yes"]["ips"] & groups["no"]["ips"]),
            "p_sessions": p("with_commands", "sessions"), "p_first": p("first_with_commands", "first_addresses")}


def _game(start) -> dict:
    d = phone._read_game(start)
    players = d["players"]
    return {"enabled": phone._has_game(), "found": d["found"], "control": d["control"], "played": len(players),
            "played_found": d["played"], "levels": phone._levels(players, 5 if conf.HONEYPOT_LURE else 3),
            "moves": sum(e["moves"] for e in players),
            "players": [{"ip": phone._text(e["ip"], 45), "level": e["level"], "moves": e["moves"], "sessions": e["sessions"],
                         "last": phone._unix(e["last"])} for e in players[:PLAYERS_SHOWN]]}


def report(days=7, since="") -> dict:
    days, slots = phone._slots({"days": days})
    begin, source = _since(since)
    key = (days, begin)
    with _lock:
        now = time.monotonic()
        for k in [k for k, (at, _) in _kept.items() if now - at >= KEEP_S]:
            del _kept[k]
        if key not in _kept:
            got = _read(slots[0].isoformat(), begin)
            got["game"] = _game(slots[0])
            got["made"] = int(time.time())
            while len(_kept) >= KEEP_MAX:
                del _kept[next(iter(_kept))]
            _kept[key] = (now, got)
        got = _kept[key][1]
    return {**got, "days": days, "periods": phone._periods(), "since": begin, "since_source": source,
            "notice_on": bool(conf.HONEYPOT_NOTICE), "shared": SHARED, "max_rows": MAX_ROWS}


@router.get("/api/evaluation")
def evaluation(request: Request, days: int = 7, since: str = ""):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if since and not _time(since):
        return JSONResponse({"error": "bad parameters"}, 400)
    return report(days if days in phone.PERIODS else 7, since)

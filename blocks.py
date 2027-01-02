"""Alert's own record of the blocks it asked for.

A router reboot drops address-list entries that have a timeout, and a router that fetches its list itself
(/feed/router) needs one: both are served from here. `until` is the unix time the block ends, 0 = permanent;
`seen` = the block reached the router over SSH. `rev` changes with every change of the content.
"""
import json
import os
import re
import sqlite3
import time
from contextlib import closing

import conf

DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")

_PARTS = re.compile(r"(?:\d+[wdhms])+")                              # "1w2d3h", in any order
_CLOCK = re.compile(r"(?:(\d+)w)?(?:(\d+)d)?(\d\d):(\d\d):(\d\d)")        # "1w2d03:04:05"
_UNITS = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}


def duration(text):
    """Seconds of a RouterOS duration, None when it is not one."""
    text = str(text or "").strip()
    if _PARTS.fullmatch(text):
        return sum(int(n) * _UNITS[u] for n, u in re.findall(r"(\d+)([wdhms])", text))
    m = _CLOCK.fullmatch(text)
    return sum(int(g) * u for g, u in zip(m.groups(), (604800, 86400, 3600, 60, 1)) if g) if m else None


def format_duration(seconds: int) -> str:
    out = ""
    for unit, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        n, seconds = divmod(seconds, size)
        out += f"{n}{unit}" if n else ""
    return out


def _db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("CREATE TABLE IF NOT EXISTS blocks (ip TEXT PRIMARY KEY, comment TEXT, until REAL, added REAL, seen INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS block_meta (k TEXT PRIMARY KEY, v TEXT)")
    return closing(conn)


def _bump(conn, key="rev"):
    conn.execute("INSERT OR IGNORE INTO block_meta (k, v) VALUES (?, '0')", (key,))
    conn.execute("UPDATE block_meta SET v = CAST(v AS INTEGER) + 1 WHERE k = ?", (key,))


# Writing the record must never stop a block or an unblock on the router: errors are only said.

def record(ips, comment: str, seconds: int, seen: bool = True, keep: bool = False) -> bool:
    """Remembers blocks lasting `seconds` (0 = permanent). `keep`: an existing record is left as it is, unless it is
    a short one and the new block is not."""
    now = time.time()
    until = now + seconds if seconds else 0
    verb = "INSERT OR IGNORE" if keep else "INSERT OR REPLACE"
    try:
        with _db() as conn, conn:
            conn.execute("DELETE FROM blocks WHERE until > 0 AND until <= ?", (now,))
            if not comment.startswith("short-") and conn.executemany(
                    "DELETE FROM blocks WHERE ip = ? AND comment LIKE 'short-%'", [(ip,) for ip in ips]).rowcount:
                _bump(conn, "renew")        # the router has to write the new timeouts, see routes/feed.py
            cur = conn.executemany(f"{verb} INTO blocks (ip, comment, until, added, seen) VALUES (?,?,?,?,?)",
                                   [(ip, comment, until, now, int(seen)) for ip in ips])
            if cur.rowcount:
                _bump(conn)
        return True
    except sqlite3.Error as e:
        print(f"blocks: record not written: {e}", flush=True)
        return False


def restore(rows) -> int:
    """Adds blocks Sentinel holds and this record lost: rows of (ip, comment, until). An existing record stays as it is."""
    now = time.time()
    with _db() as conn, conn:
        conn.execute("DELETE FROM blocks WHERE until > 0 AND until <= ?", (now,))
        n = conn.executemany("INSERT OR IGNORE INTO blocks (ip, comment, until, added, seen) VALUES (?,?,?,?,0)",
                             [(ip, comment, until, now) for ip, comment, until in rows]).rowcount
        if n:
            _bump(conn)
    return n


def forget(ips) -> bool:
    try:
        with _db() as conn, conn:
            if conn.executemany("DELETE FROM blocks WHERE ip = ?", [(ip,) for ip in ips]).rowcount:
                _bump(conn)
        return True
    except sqlite3.Error as e:
        print(f"blocks: record not removed: {e}", flush=True)
        return False


def mark_seen(ips, seen: bool) -> None:
    try:
        with _db() as conn, conn:
            conn.executemany("UPDATE blocks SET seen = ? WHERE ip = ?", [(int(seen), ip) for ip in ips])
    except sqlite3.Error as e:
        print(f"blocks: record not updated: {e}", flush=True)


def valid(now: float | None = None) -> list:
    now = time.time() if now is None else now
    with _db() as conn:
        rows = conn.execute("SELECT ip, comment, until, added, seen FROM blocks WHERE until = 0 OR until > ? ORDER BY ip",
                            (now,)).fetchall()
    return [dict(zip(("ip", "comment", "until", "added", "seen"), r)) for r in rows]


def meta_get(key: str, default=None):
    with _db() as conn:
        row = conn.execute("SELECT v FROM block_meta WHERE k = ?", (key,)).fetchone()
    return json.loads(row[0]) if row else default


def meta_set(key: str, value) -> None:
    with _db() as conn, conn:
        if value is None:
            conn.execute("DELETE FROM block_meta WHERE k = ?", (key,))
        else:
            conn.execute("INSERT OR REPLACE INTO block_meta (k, v) VALUES (?, ?)", (key, json.dumps(value)))


def rev() -> int:
    return int(meta_get("rev", 0))

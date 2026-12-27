"""Escalating automatic blocks.

An address blocked by auto_block that comes back once the block expired gets the next, longer step from
`[mikrotik] escalation` (e.g. `1d,1w,4w`); the last step repeats. The level is kept in the database and forgotten after
`FORGET_AFTER` seconds without a new block, so an address that stayed away for a year starts from the first step again.
Empty list = off: the caller keeps its fixed timeout.
"""
import re
import sqlite3
import time

import conf as _conf

FORGET_AFTER = 365 * 86400
_STEP = re.compile(r"^(\d{1,4}[smhdw]){1,4}$")      # the same shape mikrotik.block_ip accepts


def parse(text: str) -> list:
    steps = [s.strip() for s in str(text or "").split(",") if s.strip()]
    return steps if steps and all(_STEP.match(s) for s in steps) else []


def _conn(db):
    c = sqlite3.connect(db or _conf.DATA_DIR + "/alerts.db", timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS block_levels (ip TEXT PRIMARY KEY, level INTEGER, last_ts REAL)")
    return c


def level(ip: str, db=None) -> int:
    c = _conn(db)
    try:
        r = c.execute("SELECT level FROM block_levels WHERE ip=?", (ip,)).fetchone()
        return r[0] if r else 0
    finally:
        c.close()


def next_timeout(ip: str, steps: list, db=None, now=None, record=True):
    """The timeout for this block of `ip` (and, with `record`, notes that it happened), or None when escalation is off."""
    if not steps:
        return None
    now = time.time() if now is None else now
    c = _conn(db)
    try:
        r = c.execute("SELECT level, last_ts FROM block_levels WHERE ip=?", (ip,)).fetchone()
        lvl = r[0] if r and now - r[1] <= FORGET_AFTER else 0
        if not record:
            return steps[min(lvl, len(steps) - 1)]
        c.execute("INSERT OR REPLACE INTO block_levels (ip, level, last_ts) VALUES (?,?,?)", (ip, lvl + 1, now))
        c.execute("DELETE FROM block_levels WHERE last_ts < ?", (now - FORGET_AFTER,))
        c.commit()
        return steps[min(lvl, len(steps) - 1)]
    finally:
        c.close()

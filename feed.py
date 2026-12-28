"""Blocklist feed: attacking addresses seen by the honeypot, handed to named recipients.

Only metadata leaves (address, counts, services, ports, country, ISP, first and last seen, score). The captured payload
(logins, passwords, commands) is never part of it. Private and whitelisted (`auto_block_ignore`) addresses are never
exported. Every recipient has a token of their own, stored only as a SHA-256 hash, that can be revoked.
"""
from __future__ import annotations

import csv
import hashlib
import io
import secrets
import threading
import time
from collections import deque
from datetime import datetime

BROWSER_LIKE = "browser-like"        # honeypot.BROWSER_LIKE
TOKEN_PREFIX = "sfd_"
# "list" reads the attackers' list, "router" reads the blocks of the router (/feed/router); neither opens the other
PREFIXES = {"list": TOKEN_PREFIX, "router": "sfr_"}
MAX_NAME = 80
MAX_NOTE = 200

_lock = threading.Lock()
_cache: dict = {}      # key -> (expires, entries)
_buckets: dict = {}    # token id -> deque of request times


def reset_state() -> None:
    with _lock:
        _cache.clear()
        _buckets.clear()


# ── Entries ───────────────────────────────────────────────────────────────

def build(rows, is_public, ignored, min_hits: int = 3, min_services: int = 2, service: str = "") -> list:
    """Aggregate attack rows per address. An address is kept with `min_hits` hits or `min_services` different services."""
    acc: dict = {}
    skip: set = set()
    solid: set = set()      # the others may be innocent visitors of a web page, see honeypot.py
    for r in rows:
        ip = r.get("src_ip") or ""
        # the proxy (protocol https) sees TLS only, which any web page can cause
        if r.get("protocol") != "https" and not str(r.get("payload") or "").startswith("[" + BROWSER_LIKE):
            solid.add(ip)
        if not ip or ip in skip or (service and r.get("protocol") != service):
            continue
        if ip not in acc and (not is_public(ip) or ignored(ip)):
            skip.add(ip)
            continue
        a = acc.setdefault(ip, {"ip": ip, "hits": 0, "services": set(), "ports": set(), "country": "", "isp": "",
                                "first_seen": r["ts"], "last_seen": r["ts"]})
        a["hits"] += 1
        if r.get("protocol"):
            a["services"].add(r["protocol"])
        if r.get("dst_port") is not None:
            a["ports"].add(int(r["dst_port"]))
        a["country"] = a["country"] or (r.get("country") or "")
        a["isp"] = a["isp"] or (r.get("isp") or "")
        a["first_seen"], a["last_seen"] = min(a["first_seen"], r["ts"]), max(a["last_seen"], r["ts"])
    out = []
    for a in acc.values():
        if a["ip"] not in solid or (a["hits"] < min_hits and len(a["services"]) < min_services):
            continue
        a["services"], a["ports"] = sorted(a["services"]), sorted(a["ports"])
        a["score"] = a["hits"] + 10 * (len(a["services"]) - 1)
        out.append(a)
    out.sort(key=lambda e: (-e["score"], e["ip"]))
    return out


def cached(key, ttl: int, fn):
    """Entries for `key`, computed by `fn` at most once per `ttl` seconds."""
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] > now and ttl > 0:
            return hit[1]
    value = fn()
    if ttl > 0:
        with _lock:
            for old in [k for k, v in _cache.items() if v[0] <= now]:
                del _cache[old]                 # the key carries the hour: an old one is never asked for again
            _cache[key] = (now + ttl, value)
    return value


# ── Rendering ─────────────────────────────────────────────────────────────

def to_txt(entries) -> str:
    return "".join(e["ip"] + "\n" for e in entries)


def to_fail2ban(entries) -> str:
    head = ("# Sentinel Alert blocklist, one address per line.\n"
            "# fail2ban: grep -v '^#' feed.txt | xargs -r fail2ban-client set <jail> banip\n")
    return head + to_txt(entries)


def _cell(value) -> str:
    s = str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(entries) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["ip", "score", "hits", "first_seen", "last_seen", "services", "ports", "country", "isp"])
    for e in entries:
        w.writerow([e["ip"], e["score"], e["hits"], e["first_seen"], e["last_seen"], ";".join(e["services"]),
                    ";".join(str(p) for p in e["ports"]), _cell(e["country"]), _cell(e["isp"])])
    return out.getvalue()


def to_json(entries) -> dict:
    return {"generated": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"), "count": len(entries), "entries": list(entries)}


def etag(body: str) -> str:
    return '"' + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16] + '"'


# ── Rate limit ────────────────────────────────────────────────────────────

def rate_ok(token_id: int, limit: int, now: float | None = None):
    """(allowed, seconds to wait) for a token with `limit` requests per minute."""
    now = time.time() if now is None else now
    with _lock:
        q = _buckets.setdefault(token_id, deque())
        while q and q[0] <= now - 60:
            q.popleft()
        if limit > 0 and len(q) >= limit:
            return False, max(1, int(q[0] + 60 - now) + 1)
        q.append(now)
    return True, 0


# ── Tokens ────────────────────────────────────────────────────────────────

def ensure(conn) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS feed_tokens ("
                 "id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, note TEXT, token_hash TEXT UNIQUE, "
                 "created TEXT, revoked TEXT, last_used TEXT, downloads INTEGER DEFAULT 0, scope TEXT DEFAULT 'list')")
    if "scope" not in {r[1] for r in conn.execute("PRAGMA table_info(feed_tokens)")}:
        conn.execute("ALTER TABLE feed_tokens ADD COLUMN scope TEXT DEFAULT 'list'")
        conn.commit()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token(conn, name: str, note: str = "", scope: str = "list"):
    """Create a token for a recipient; the plain token is returned once and never stored."""
    ensure(conn)
    token = PREFIXES[scope] + secrets.token_urlsafe(32)
    cur = conn.execute("INSERT INTO feed_tokens (name, note, token_hash, created, scope) VALUES (?,?,?,?,?)",
                       (name[:MAX_NAME], note[:MAX_NOTE], _hash(token), datetime.now().isoformat(timespec="seconds"), scope))
    conn.commit()
    return cur.lastrowid, token


def check(conn, token, scope: str = "list"):
    """The active token row for `token`, or None (unknown, empty or revoked)."""
    if not token or not isinstance(token, str):
        return None
    ensure(conn)
    row = conn.execute("SELECT id, name FROM feed_tokens WHERE token_hash=? AND revoked IS NULL AND COALESCE(scope,'list')=?",
                       (_hash(token), scope)).fetchone()
    return {"id": row[0], "name": row[1]} if row else None


def list_tokens(conn) -> list:
    ensure(conn)
    cur = conn.execute("SELECT id, name, note, created, revoked, last_used, downloads, scope FROM feed_tokens ORDER BY id")
    keys = [d[0] for d in cur.description]
    return [dict(zip(keys, r)) for r in cur.fetchall()]


def revoke(conn, token_id: int) -> bool:
    ensure(conn)
    cur = conn.execute("UPDATE feed_tokens SET revoked=? WHERE id=? AND revoked IS NULL",
                       (datetime.now().isoformat(timespec="seconds"), token_id))
    conn.commit()
    return cur.rowcount > 0


def touch(conn, token_id: int) -> None:
    conn.execute("UPDATE feed_tokens SET last_used=?, downloads=COALESCE(downloads,0)+1 WHERE id=?",
                 (datetime.now().isoformat(timespec="seconds"), token_id))
    conn.commit()


def seen_now(conn, token_id: int) -> None:
    conn.execute("UPDATE feed_tokens SET last_used=? WHERE id=?", (datetime.now().isoformat(timespec="seconds"), token_id))
    conn.commit()

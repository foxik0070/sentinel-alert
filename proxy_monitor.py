"""Proxy Monitor — reads nginx stream access logs from a remote server via SSH.

Runs two daemon threads:
  - _poll_worker: every 5 s fetches new log lines via SSH, deduplicates, updates stats
  - _speed_worker: every 2 s computes KB/s metrics and appends to speed_history

Log format (nginx stream):
  1.2.3.4 [01/Jun/2026:18:38:37 +0000] "git.example.com" -> 192.168.1.212:443 15234/8432 0.456s
"""
import texts
from datetime import datetime
import sshopts
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import threading
import time

import geoip
import conf as _conf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_on_attack = None   # callback(dict) — set by app.py to push to WebSocket
_on_warn   = None   # callback(dict) — fires on connected state transitions
_prev_connected: bool | None = None



def _known_hosts() -> str:
    import conf
    return os.path.join(conf.DATA_DIR, "known_hosts")

def set_attack_callback(fn):
    global _on_attack
    _on_attack = fn


def set_warn_callback(fn):
    global _on_warn
    _on_warn = fn


def _notify_status_change(connected: bool, error: str = ""):
    global _prev_connected
    if _prev_connected == connected:
        return
    prev, _prev_connected = _prev_connected, connected
    if prev is None:
        return  # skip initial state, don't spam on startup
    if _on_warn is None:
        return
    if not connected:
        _on_warn({"type": "log", "level": "warn", "source": "proxy",
                  **texts.log_event("proxy_down_log", server=_server, why=f": {error}" if error else "")})
    else:
        _on_warn({"type": "log", "level": "info", "source": "proxy",
                  **texts.log_event("proxy_up_log", server=_server)})


def _is_external(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local)
    except ValueError:
        return False

def is_attack(conn_dest_port: int, domain: str, src_ip: str) -> bool:
    """An attack, or legitimate traffic through the proxy?

    nginx sends whatever fails its rules (unknown domain, internal service
    from outside) to `default 127.0.0.1:1` — such a connection was dropped by the proxy. Without SNI
    it is a scan by IP. A connection handed to a real backend, on the other hand, is ordinary
    use of the service and does not count as an attack (previously every external access was an attack,
    including our own clients from work). Whitelisted networks are never an attack.
    """
    try:
        import mikrotik
        if mikrotik.is_whitelisted(src_ip):
            return False
    except Exception:
        pass
    no_sni = (domain or "").strip() in ("", "-", "unknown")
    return conn_dest_port in (0, 1) or no_sni


_STATS_FILE = os.path.join(_conf.DATA_DIR, "proxy_stats.json")

# nginx writes the month as an English abbreviation regardless of locale, but `%b` in strptime
# depends on the process locale — hence the map.
_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def _iso_time(date_str, time_str):
    """`31/Oct/2026` + `00:32:02` -> `2026-10-31T00:32:02`.

    Previously `ts` stored the date the way nginx writes it. String
    comparison then sorted `31/Oct/...` ABOVE every `2026-...`, so such
    rows satisfied every `ts >= ...` — "last N minutes" statistics
    always counted them and age-based cleanup never deleted them.
    """
    try:
        day, month, year = date_str.split("/")
        return "%04d-%02d-%02dT%s" % (int(year), _MONTHS[month], int(day), time_str)
    except Exception:
        # An unrecognized format is better stored as now than as a string that breaks
        # comparisons.
        return datetime.now().replace(microsecond=0).isoformat()


_PATTERN = re.compile(
    r"(?P<src_ip>[0-9a-fA-F.:]+)\s+"
    r"\[(?P<date>\d{2}/\w+/\d{4}):(?P<time>\d{2}:\d{2}:\d{2})[^\]]*\]\s+"
    r'"(?P<domain>[^"]+)"\s+->\s+'
    r"(?P<dest_ip>[^:]+):(?P<dest_port>\d+)\s+"
    r"(?P<tx>\d+)/(?P<rx>\d+)\s+"
    r"(?P<duration>[0-9.]+)s"
)

data_store = {
    "total_tx": 0, "total_rx": 0,
    "last_tx": 0, "last_rx": 0, "last_conn": 0,
    "speed_tx": 0.0, "speed_rx": 0.0, "speed_conn": 0.0,
    "total_connections": 0,
    "top_domains": {}, "top_ips": {},
    "domain_stats": {},   # {domain: {"ext": int, "int": int}}
    "recent_connections": [],
    "bans": [],
    "speed_history": {"labels": [], "tx": [], "rx": [], "conn": []},
    "connected": False,
    "server": "",
    "last_error": "",
}

_lock = threading.Lock()
_seen: dict = {}            # hashes of processed lines, oldest first
_SEEN_MAX = 20000
_boot_id = None             # newest row of `attacks` from before this run

_server = ""
_ssh_user = "root"
_ssh_key = ""
_log_files: list = []


def record_attack(db_path: str, ev: dict) -> bool:
    """Stores a proxy event. False = an earlier run already recorded it: the lines read again after a restart must
    not be counted, blocked or announced again."""
    global _boot_id
    try:
        conn = sqlite3.connect(db_path)
        try:
            if _boot_id is None:
                _boot_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM attacks").fetchone()[0]
            key = (ev["ts"], ev["src_ip"], ev["dst_port"], ev["protocol"], ev.get("domain", ""))
            first = conn.execute("SELECT MIN(id) FROM attacks WHERE ts=? AND src_ip=? AND dst_port=? AND protocol=? "
                                 "AND payload=?", key).fetchone()[0]
            if first is None:
                conn.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country, lat, lon, isp) "
                             "VALUES (?,?,?,?,?,?,?,?,?)",
                             key + (ev.get("country", ""), ev.get("lat", 0), ev.get("lon", 0), ev.get("isp", "")))
                conn.commit()
            return first is None or first > _boot_id
        finally:
            conn.close()
    except sqlite3.Error:
        return True


def _fetch_lines(n=500):
    """Return list of lines on success, None on any SSH failure."""
    if not _server or not _log_files:
        return None
    files = " ".join(_log_files)
    cmd = [
        "ssh", *sshopts.control_opts(), "-i", _ssh_key,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        # The first connection stores the host key, later ones verify it (no blind trust).
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=" + _known_hosts(),
        "-o", "LogLevel=ERROR",
        f"{_ssh_user}@{_server}",
        # the last lines of EACH file; a missing one must not look like a lost connection
        f"tail -q -n {n} {files} 2>/dev/null || true",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            err = (r.stderr.strip() or f"SSH exit {r.returncode}")[:200]
            with _lock:
                data_store["connected"] = False
                data_store["last_error"] = err
            return None
        return r.stdout.splitlines()
    except Exception as e:
        with _lock:
            data_store["connected"] = False
            data_store["last_error"] = str(e)[:200]
        return None


def _process_lines(lines: list[str]) -> int:
    count = 0
    for line in lines:
        h = hash(line)
        if h in _seen:
            continue
        _seen[h] = None
        if len(_seen) > _SEEN_MAX:
            del _seen[next(iter(_seen))]        # forgetting everything would replay the whole tail

        m = _PATTERN.search(line)
        if not m:
            continue
        d = m.groupdict()
        tx, rx = int(d["tx"]), int(d["rx"])
        src_ip_for_check = d["src_ip"]
        if tx == 0 and rx == 0 and not _is_external(src_ip_for_check):
            continue
        domain = d["domain"] or d.get("dest_ip") or "unknown"
        src_ip = d["src_ip"]
        dest = f"{d['dest_ip']}:{d['dest_port']}"
        dest_port = int(d.get("dest_port") or 0)
        # nginx stream proxy listens exclusively on port 443 → all connections are HTTPS
        # dest_port is the upstream backend port, not the listener port
        proto = "https"

        now = time.time()
        conn = {
            "time": d["time"],
            "date": d["date"],
            "epoch": now,
            "src_ip": src_ip,
            "proxy_port": dest_port,
            "dest": dest,
            "domain": domain,
            "tx": tx,
            "rx": rx,
            "duration": d["duration"],
            "protocol": proto,
        }
        with _lock:
            data_store["total_tx"] += tx
            data_store["total_rx"] += rx
            data_store["total_connections"] += 1
            data_store["recent_connections"].insert(0, conn)
            if len(data_store["recent_connections"]) > 5000:
                data_store["recent_connections"].pop()
            _count_24h(domain, src_ip, tx, rx, now)

        # Push external connections as attack events for globe + log
        if _on_attack and _is_external(src_ip) and is_attack(dest_port, d["domain"], src_ip):
            try:
                lat, lon, country, isp = geoip.lookup(src_ip)
                if lat or lon:
                    ts = _iso_time(d['date'], d['time'])
                    _on_attack({
                        "type": "attack",
                        "ts": ts,
                        "src_ip": src_ip,
                        "dst_port": dest_port,
                        "protocol": proto,
                        "country": country,
                        "lat": lat, "lon": lon,
                        "isp": isp,
                        "domain": domain,
                        # TLS to port 443 is all the proxy sees, and any web page can make a visitor send that
                        "browser_like": True,
                    })
            except Exception:
                pass
        count += 1
    return count


def _load_stats():
    try:
        with open(_STATS_FILE) as f:
            s = json.load(f)
        with _lock:
            for k in ("total_tx", "total_rx", "total_connections", "bans"):
                if k in s:
                    data_store[k] = s[k]
    except Exception:
        pass


# The 24 h totals do not come from the list of connections (it is cut at 5000): they are counted per hour as the
# connections arrive, and an hour that leaves the window is subtracted.
_KEYS_PER_HOUR = 5000
_hours: dict = {}       # hour -> {"domains": {domain: [bytes, ext, int]}, "ips": {ip: [tx, rx, hits]}}
_total = {"domains": {}, "ips": {}}


def _add(table: dict, key: str, values: list, sign: int = 1) -> None:
    row = table.setdefault(key, [0] * len(values))
    for i, v in enumerate(values):
        row[i] += sign * v
    if not any(row):
        del table[key]


def _count_24h(domain: str, ip: str, tx: int, rx: int, now: float) -> None:
    """Lock must be held."""
    hour = _hours.setdefault(int(now // 3600), {"domains": {}, "ips": {}})
    ext = _is_external(ip)
    for kind, key, values in (("domains", domain, [tx + rx, int(ext), int(not ext)]), ("ips", ip, [tx, rx, 1])):
        if key not in hour[kind] and len(hour[kind]) >= _KEYS_PER_HOUR:
            key = "(other)"         # a flood of made-up names must not grow without limit
        _add(hour[kind], key, values)
        _add(_total[kind], key, values)


def _recompute_24h():
    """Drops what is older than 24h and publishes the totals. Lock must be held."""
    now = time.time()
    data_store["recent_connections"] = [
        c for c in data_store["recent_connections"] if c.get("epoch", 0) >= now - 86400
    ]
    for hour in [h for h in _hours if h < int(now // 3600) - 23]:
        for kind, table in _hours.pop(hour).items():
            for key, values in table.items():
                _add(_total[kind], key, values, -1)
    data_store["top_domains"] = {d: v[0] for d, v in _total["domains"].items()}
    data_store["domain_stats"] = {d: {"ext": v[1], "int": v[2]} for d, v in _total["domains"].items()}
    data_store["top_ips"] = {ip: {"tx": v[0], "rx": v[1], "hits": v[2]} for ip, v in _total["ips"].items()}


def save_state():
    """One-shot flush of state to disk (also called on graceful shutdown)."""
    try:
        with _lock:
            snapshot = {k: data_store[k] for k in
                        ("total_tx", "total_rx", "total_connections", "bans")}
        os.makedirs(os.path.dirname(_STATS_FILE), exist_ok=True)
        _conf.write_data(_STATS_FILE, json.dumps(snapshot))
    except Exception:
        pass


def _save_stats():
    while True:
        time.sleep(60)
        save_state()


def _poll_worker():
    lines = _fetch_lines(1000)
    if lines is not None:
        _process_lines(lines)
        with _lock:
            data_store["connected"] = True
            data_store["last_error"] = ""
            _recompute_24h()
    _notify_status_change(lines is not None,
                          data_store.get("last_error", "") if lines is None else "")

    while True:
        time.sleep(5)
        lines = _fetch_lines(200)
        if lines is not None:
            _process_lines(lines)
        with _lock:
            if lines is not None:
                data_store["connected"] = True
                data_store["last_error"] = ""
            _recompute_24h()
        _notify_status_change(lines is not None,
                              data_store.get("last_error", "") if lines is None else "")


def _speed_worker():
    first = True
    while True:
        time.sleep(2)
        with _lock:
            ctx = data_store["total_tx"]
            crx = data_store["total_rx"]
            cconn = data_store["total_connections"]
            if first:
                data_store["last_tx"] = ctx
                data_store["last_rx"] = crx
                data_store["last_conn"] = cconn
                first = False
            else:
                data_store["speed_tx"] = round((ctx - data_store["last_tx"]) / 1024 / 2, 2)
                data_store["speed_rx"] = round((crx - data_store["last_rx"]) / 1024 / 2, 2)
                data_store["speed_conn"] = round((cconn - data_store["last_conn"]) / 2, 1)
                data_store["last_tx"] = ctx
                data_store["last_rx"] = crx
                data_store["last_conn"] = cconn

                ts = time.strftime("%H:%M:%S")
                h = data_store["speed_history"]
                h["labels"].append(ts)
                h["tx"].append(data_store["speed_tx"])
                h["rx"].append(data_store["speed_rx"])
                h["conn"].append(data_store["speed_conn"])
                if len(h["labels"]) > 40:
                    for k in ("labels", "tx", "rx", "conn"):
                        h[k].pop(0)


def add_ban(ban_dict: dict):
    """Called by fail2ban webhook or collector to register a new ban."""
    with _lock:
        data_store["bans"].insert(0, ban_dict)
        data_store["bans"] = data_store["bans"][:50]


def start(server: str, ssh_user: str, log_files: list, ssh_key: str):
    global _server, _ssh_user, _log_files, _ssh_key
    _server = server
    _ssh_user = ssh_user
    _log_files = log_files if isinstance(log_files, list) else [log_files]
    _ssh_key = ssh_key
    data_store["server"] = server

    if not _server:
        data_store["last_error"] = "No proxy server configured — set proxy.server in sentinel-alert.conf"
        return

    _load_stats()
    threading.Thread(target=_poll_worker,  daemon=True).start()
    threading.Thread(target=_speed_worker, daemon=True).start()
    threading.Thread(target=_save_stats,   daemon=True).start()
    print(f"proxy: monitoring {_server} logs: {', '.join(_log_files)}")

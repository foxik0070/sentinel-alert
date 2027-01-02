#!/usr/bin/env python3
"""Pulls fail2ban bans from a set of remote hosts over SSH.

Discovers hosts from /etc/hosts (loopback skipped). For each host, runs
`fail2ban-client status sshd`, parses banned IPs, enriches with GeoIP, and
upserts into ban_history.
"""
import texts
import sshopts
import os
import re
import socket
import sqlite3
import subprocess
from datetime import datetime, timedelta

import conf
import geoip

sqlite3.register_adapter(datetime, lambda val: val.isoformat())

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")
SSH_KEY = conf.SSH_KEY
SSH_USER = os.environ.get("SENTINEL_SSH_USER") or conf.COLLECTOR_SSH_USER
HOSTS_FILE = os.environ.get("SENTINEL_HOSTS_FILE") or conf.COLLECTOR_HOSTS_FILE


def _known_hosts() -> str:
    """New keys go to the data directory: it is writable under the sandbox of the unit, ~/.ssh is not. Keys pinned in
    ~/.ssh/known_hosts before are still checked."""
    return os.path.join(conf.DATA_DIR, "known_hosts") + " ~/.ssh/known_hosts"


def discover_hosts():
    """Return hostnames to poll.

    If collector.monitor_hosts is set in conf, use that list explicitly.
    Otherwise auto-discover from hosts_file (loopback/IPv6 skipped).
    collector.exclude_hosts (names or IPs) are always skipped.
    collector.enabled = false: no remote host at all (no SSH).
    """
    if not conf.COLLECTOR_ENABLED:
        return []
    if conf.COLLECTOR_MONITOR_HOSTS:
        return [h for h in conf.COLLECTOR_MONITOR_HOSTS if h not in conf.COLLECTOR_EXCLUDE_HOSTS]

    if not os.path.exists(HOSTS_FILE):
        return []
    hosts = []
    with open(HOSTS_FILE) as f:
        for raw in f:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ip, names = parts[0], parts[1:]
            if ip.startswith("127.") or ip.startswith("::") or ip.startswith("fe80") or ip.startswith("ff"):
                continue
            if any(n in conf.COLLECTOR_EXCLUDE_HOSTS for n in names) or ip in conf.COLLECTOR_EXCLUDE_HOSTS:
                continue
            for name in names:
                if name in ("localhost",) or name.startswith("ip6-"):
                    continue
                hosts.append(name)
                break
    return hosts


# host -> addresses banned there at the last poll. An address that left the list and is back was banned again.
_banned: dict = {}
REPEAT_AFTER = timedelta(hours=1)       # the same address from more hosts, or flapping, is one ban


def poll_host(host, timeout=5):
    """Return list of newly-recorded ban events for `host`.

    Skips bans already recorded: an address counts again when it was banned anew. Quietly returns [] on SSH/parse failure.
    """
    try:
        cmd = [
            "ssh", *sshopts.control_opts(), "-i", SSH_KEY,
            "-o", "BatchMode=yes",
            "-o", f"ConnectTimeout={timeout}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + _known_hosts(),
            f"{SSH_USER}@{host}",
            "fail2ban-client status sshd",
        ]
        output = subprocess.check_output(
            cmd, stderr=subprocess.STDOUT, text=True, timeout=timeout + 3
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        return []

    match = re.search(r"Banned IP list:\s*(.*)", output, re.DOTALL)
    if not match:
        return []
    ips = [ip.strip() for ip in match.group(1).split() if ip.strip()]
    before = _banned.get(host)          # None = first poll since the start: what is recorded is not news
    _banned[host] = set(ips)
    if not ips:
        return []

    events = []
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        for ip in ips:
            # a recorded ban is not news again, with or without GeoIP (tasks.py fills in missing places)
            last = cur.execute("SELECT MAX(timestamp) FROM ban_history WHERE ip=?", (ip,)).fetchone()[0]
            if last and (before is None or ip in before
                         or str(last).replace(" ", "T") > (datetime.now() - REPEAT_AFTER).isoformat()):
                continue
            lat, lon, country, isp = geoip.lookup(ip)
            ts = datetime.now()
            cur.execute(
                "INSERT INTO ban_history (ip, country, lat, lon, isp, timestamp) "
                "VALUES (?,?,?,?,?,?)",
                (ip, country, lat, lon, isp, ts),
            )
            events.append({
                "ts": ts.isoformat(),
                "src_ip": ip,
                "dst_port": 22,
                "protocol": "fail2ban",
                "country": country,
                "lat": lat,
                "lon": lon,
                "isp": isp,
                "source_host": host,
            })
        conn.commit()
    finally:
        conn.close()
    return events


def poll_host_with_log(host):
    """Return (ban_events, log_event) for a host. log_event always present."""
    try:
        events = poll_host(host)
    except Exception as e:
        return [], {"type": "log", "level": "warn", "source": "fail2ban",
                    **texts.log_event("f2b_host_err_log", host=host, why=e)}
    if events:
        return events, {"type": "log", "level": "attack", "source": "fail2ban",
                        **texts.log_event("f2b_new_log", host=host, n=len(events),
                                          ips=", ".join(e["src_ip"] for e in events[:3]) + ("…" if len(events) > 3 else ""))}
    return [], None  # silent on hosts with no new data


def _parse_who(output, node):
    """Parse `who` output, return list of {username, ip, node} dicts."""
    sessions = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        username = parts[0]
        src = None
        for p in reversed(parts):
            if p.startswith('(') and p.endswith(')') and len(p) > 2:
                src = p[1:-1]
                break
        if not src or src.startswith(':'):  # :0, :1 = local console/display
            continue
        ip = src
        if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', src):
            try:
                ip = socket.gethostbyname(src)
            except Exception:
                continue
        sessions.append({'username': username, 'ip': ip, 'node': node})
    return sessions


def poll_local_sessions():
    """Return active SSH sessions on the local machine."""
    try:
        out = subprocess.check_output(['who'], text=True, timeout=5,
                                      stderr=subprocess.DEVNULL)
        return _parse_who(out, socket.gethostname())
    except Exception:
        return []


def poll_active_sessions(host):
    """Return active SSH sessions on a remote host via `who` over SSH."""
    try:
        cmd = [
            "ssh", *sshopts.control_opts(), "-i", SSH_KEY,
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            # the first connection stores the host key, later ones verify it
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + _known_hosts(),
            "-o", "LogLevel=ERROR",
            f"{SSH_USER}@{host}",
            "who",
        ]
        out = subprocess.check_output(cmd, stderr=subprocess.PIPE,
                                      text=True, timeout=8)
        return _parse_who(out, host)
    except subprocess.CalledProcessError as e:
        if "Host key verification failed" in str(e.stderr):          # a reinstalled host, or somebody in between
            print(f"collector: the host key of {host} changed, its sessions are not read", flush=True)
        return []
    except Exception:
        return []


def _ssh(host: str, remote_cmd: str, timeout: int = 6) -> tuple[bool, str]:
    """Runs a command on the host over SSH. Returns (ok, output)."""
    try:
        out = subprocess.check_output(
            ["ssh", *sshopts.control_opts(), "-i", SSH_KEY, "-o", "BatchMode=yes",
             "-o", f"ConnectTimeout={timeout}",
             "-o", "StrictHostKeyChecking=accept-new",
             "-o", "UserKnownHostsFile=" + _known_hosts(),
             f"{SSH_USER}@{host}", remote_cmd],
            stderr=subprocess.STDOUT, text=True, timeout=timeout + 3)
        return True, out
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
        return False, getattr(e, "output", "") or str(e)


def fail2ban_jails(host: str) -> dict:
    """Returns the host's jails + the count and list of banned IPs per jail."""
    ok, out = _ssh(host, "fail2ban-client status")
    if not ok:
        return {"host": host, "ok": False, "error": out.strip()[:120], "jails": []}
    m = re.search(r"Jail list:\s*(.*)", out)
    # the names go back into a command over SSH: a tampered host must not compose one
    names = [j.strip() for j in m.group(1).split(",") if re.fullmatch(r"[\w.-]+", j.strip())] if m else []
    jails = []
    for jail in names:
        okj, sout = _ssh(host, f"fail2ban-client status {jail}")
        banned, count = [], 0
        if okj:
            mc = re.search(r"Currently banned:\s*(\d+)", sout)
            count = int(mc.group(1)) if mc else 0
            mb = re.search(r"Banned IP list:\s*(.*)", sout, re.DOTALL)
            if mb:
                banned = [ip.strip() for ip in mb.group(1).split() if ip.strip()]
        jails.append({"name": jail, "banned_count": count, "banned": banned[:100]})
    return {"host": host, "ok": True, "jails": jails}


def fail2ban_unban(host: str, jail: str, ip: str) -> tuple[bool, str]:
    """Unbans an IP from a jail on the host."""
    if not re.fullmatch(r"[\w.-]+", jail) or not re.fullmatch(r"[0-9a-fA-F:.]+", ip):
        return False, "invalid jail/ip"
    ok, out = _ssh(host, f"fail2ban-client set {jail} unbanip {ip}")
    return ok, out.strip()[:120]


def poll_all():
    total = 0
    for host in discover_hosts():
        evts = poll_host(host)
        if evts:
            print(f"{host}: {len(evts)} new ban(s)")
            total += len(evts)
    print(f"Done. {total} new ban event(s).")


if __name__ == "__main__":
    poll_all()

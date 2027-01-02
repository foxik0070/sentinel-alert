"""ARP-scan + lightweight TCP port probe.

Returns events for new/online/offline devices + per-device open-ports updates.
Port scan runs async with a small concurrency budget so it doesn't stall the
event loop or hammer the LAN.
"""
import texts
import asyncio
import os
import socket
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
import conf as _conf

sqlite3.register_adapter(datetime, lambda val: val.isoformat())

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(_conf.DATA_DIR, "alerts.db")

OFFLINE_AFTER = timedelta(minutes=10)

# Common homelab ports. Override with SCAN_PORTS env var (comma-separated).
PORTS = [int(p) for p in os.environ.get(
    "SCAN_PORTS",
    "21,22,23,25,53,80,110,123,139,143,443,445,587,993,995,"
    "1883,2375,2376,3000,3306,3389,4443,5000,5056,5432,5900,5984,"
    "6379,8006,8080,8086,8088,8123,8443,8888,"
    "9000,9090,9091,9100,9200,10250,15672,27017,32400,51820"
).split(",")]
PORT_TIMEOUT = float(os.environ.get("PORT_TIMEOUT", "0.4"))
PORT_CONCURRENCY = int(os.environ.get("PORT_CONCURRENCY", "64"))
# ports of a known device are probed this often; a new or returned one at once
PORT_INTERVAL = timedelta(seconds=int(os.environ.get("PORT_SCAN_INTERVAL", "3600")))


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def _has_net_raw() -> bool:
    """True when the process holds CAP_NET_RAW (the packaged unit grants it to an unprivileged user)."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return bool(int(line.split()[1], 16) & (1 << 13))
    except (OSError, ValueError, IndexError):
        pass
    return False


def _arp_command():
    """arp-scan needs raw sockets. As root or with CAP_NET_RAW it is called directly: `sudo` cannot work under
    NoNewPrivileges (the packaged unit sets it). Otherwise (a run from git) sudo is tried."""
    cmd = ["arp-scan", "--localnet"]
    return cmd if os.geteuid() == 0 or _has_net_raw() else ["sudo", "-n"] + cmd


def _arp_sweep():
    try:
        out = subprocess.check_output(
            _arp_command(),
            stderr=subprocess.STDOUT, text=True, timeout=30,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
        msg = getattr(e, "output", str(e))
        print(f"arp-scan failed: {msg}".strip(), file=sys.stderr)
        return None

    seen = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        ip, mac = parts[0], parts[1]
        if ip.count(".") != 3 or ":" not in mac:
            continue
        vendor = " ".join(parts[2:]) if len(parts) > 2 else None
        seen.append((ip, mac, vendor))
    return seen


async def _probe_port(ip, port):
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout=PORT_TIMEOUT)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port
    except Exception:
        return None


async def _scan_ports(ip, sem):
    async def one(p):
        async with sem:
            return await _probe_port(ip, p)
    results = await asyncio.gather(*[one(p) for p in PORTS])
    return [p for p in results if p is not None]


async def _scan_all_ports(ips):
    sem = asyncio.Semaphore(PORT_CONCURRENCY)
    out = await asyncio.gather(*[_scan_ports(ip, sem) for ip in ips])
    return dict(zip(ips, out))


def _one_per_mac(seen) -> list:
    """A device with several addresses is one device: the recorded address is kept while it answers."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        known = dict(conn.execute("SELECT mac, ip FROM devices"))
    finally:
        conn.close()
    out: dict = {}
    for ip, mac, vendor in seen:
        if mac not in out or ip == known.get(mac):
            out[mac] = (ip, mac, vendor)
    return list(out.values())


def _ports_due(seen, now) -> list:
    """Addresses whose ports are to be probed: new, returned or moved devices and those not probed for an hour."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        known = {mac: (ip, online, checked) for mac, ip, online, checked in
                 conn.execute("SELECT mac, ip, is_online, ports_checked_at FROM devices")}
    finally:
        conn.close()
    limit = (now - PORT_INTERVAL).isoformat()
    due = []
    for ip, mac, _ in seen:
        old_ip, online, checked = known.get(mac, (None, 0, None))
        if old_ip != ip or not online or str(checked or "") <= limit:
            due.append(ip)
    return due


def _port_list(text) -> list:
    return [int(p) for p in str(text or "").split(",") if p.isdigit()]


async def scan_async():
    """Run one ARP sweep + port scan. Returns list of WS-style events."""
    loop = asyncio.get_running_loop()
    seen = await loop.run_in_executor(None, _arp_sweep)
    if seen is None:
        return [{"type": "log", "level": "warn",
                 "source": "scanner", **texts.log_event("scan_arp_failed_log")}]

    events = [{"type": "log", "level": "info", "source": "scanner",
               **texts.log_event("scan_sweep_log", n=len(seen))}]
    if not seen:
        return events

    # a resolver that does not answer must not stop the web interface and the blocking
    names = dict(zip((ip for ip, _, _ in seen),
                     await asyncio.gather(*[loop.run_in_executor(None, resolve_hostname, ip) for ip, _, _ in seen])))

    # the database is on an SD card and may be locked for a while: never in the event loop
    seen = await asyncio.to_thread(_one_per_mac, seen)
    now = datetime.now()
    ip_to_ports = await _scan_all_ports(await asyncio.to_thread(_ports_due, seen, now))
    return events + await asyncio.to_thread(_record, seen, names, ip_to_ports, now)


def _record(seen, names, ip_to_ports, now) -> list:
    """Writes what was seen; returns the events of new, changed and lost devices."""
    events = []
    conn = sqlite3.connect(DB_PATH, timeout=30)
    cur = conn.cursor()
    try:
        for ip, mac, vendor in seen:
            cur.execute("SELECT is_online, ip, ports_seen, ports, ports_checked_at FROM devices WHERE mac=?", (mac,))
            prev = cur.fetchone()
            is_new = prev is None
            came_online = prev is not None and prev[0] == 0
            ip_changed = prev is not None and prev[1] != ip
            hostname = names.get(ip)
            ports = ip_to_ports.get(ip)          # None = not probed this time, the recorded ones stay
            ports_str = None if ports is None else ",".join(str(p) for p in ports)
            cur.execute(
                """
                INSERT INTO devices
                    (mac, ip, hostname, vendor, first_seen, last_seen,
                     is_online, ports, ports_checked_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    hostname = COALESCE(excluded.hostname, devices.hostname),
                    vendor = COALESCE(excluded.vendor, devices.vendor),
                    last_seen = excluded.last_seen,
                    is_online = 1,
                    ports = COALESCE(excluded.ports, devices.ports),
                    ports_checked_at = COALESCE(excluded.ports_checked_at, devices.ports_checked_at)
                """,
                (mac, ip, hostname, vendor, now, now, ports_str, None if ports is None else now),
            )
            if ports is not None:
                # the first probe of a device only records what it has
                probed = prev is not None and prev[4] is not None
                seen_before = set(_port_list(prev[2] if prev and prev[2] is not None else prev[3] if probed else ""))
                opened = sorted(set(ports) - seen_before) if probed else []
                cur.execute("UPDATE devices SET ports_seen=? WHERE mac=?",
                            (",".join(map(str, sorted(seen_before | set(ports)))), mac))
                if opened:
                    listed = ", ".join(map(str, opened))
                    events.append({"type": "device", "state": "new_port", "mac": mac, "ip": ip,
                                   "hostname": hostname, "vendor": vendor, "ports": ports, "new_ports": opened})
                    events.append({"type": "log", "level": "warn", "source": "scanner",
                                   **texts.log_event("scan_port_log", name=hostname or ip, ip=ip, ports=listed)})
            if ip_changed:
                old_ip = prev[1]
                events.append({
                    "type": "device",
                    "state": "ip_changed",
                    "mac": mac, "ip": ip, "old_ip": old_ip,
                    "hostname": hostname, "vendor": vendor,
                })
                events.append({
                    "type": "log", "level": "warn", "source": "scanner",
                    **texts.log_event("scan_ip_log", name=hostname or ip, old=old_ip, ip=ip),
                })
            if is_new or came_online:
                cur.execute("INSERT INTO device_presence VALUES (?, ?, 1)", (mac, now))
                events.append({
                    "type": "device",
                    "state": "new" if is_new else "online",
                    "mac": mac, "ip": ip,
                    "hostname": hostname, "vendor": vendor, "ports": ports,
                })
                events.append({
                    "type": "log",
                    "level": "info" if not is_new else "good",
                    "source": "scanner",
                    **texts.log_event("scan_new_log" if is_new else "scan_up_log", name=hostname or ip, ip=ip,
                                      ports=f"  ports={ports_str}" if ports_str else ""),
                })

        cutoff = now - OFFLINE_AFTER
        cur.execute("SELECT mac, ip, hostname FROM devices WHERE is_online=1 AND last_seen < ?", (cutoff,))
        going_offline = cur.fetchall()
        cur.execute("UPDATE devices SET is_online=0 WHERE is_online=1 AND last_seen < ?", (cutoff,))
        # gone when it was last seen, not when that was noticed
        cur.execute("INSERT INTO device_presence SELECT mac, last_seen, 0 FROM devices WHERE mac IN (%s)"
                    % ",".join("?" * len(going_offline)), [row[0] for row in going_offline])
        for mac, ip, hostname in going_offline:
            events.append({"type": "device", "state": "offline",
                           "mac": mac, "ip": ip, "hostname": hostname})
            events.append({"type": "log", "level": "warn", "source": "scanner",
                           **texts.log_event("scan_down_log", name=hostname or ip, ip=ip)})
        conn.commit()
    finally:
        conn.close()
    return events


def scan():
    """Sync wrapper for CLI / executor calls."""
    return asyncio.run(scan_async())


if __name__ == "__main__":
    for e in scan():
        print(e)

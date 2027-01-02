"""MikroTik integration — reads firewall address-lists via SSH, supports block/unblock.

Polls every 30 s. Exposes data_store for the API.
Block adds to 'blocked_ips' list (drop rule already present on the router).
With [mikrotik] push = false there is no SSH at all: a block is its record in blocks.py, which the router
fetches from /feed/router.
"""
import blocks
import conf
import ipaddress
import json
import sshopts
import os
import re
import socket
import sqlite3
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

_server = ""
_ssh_user = "sentinel-user"
_ssh_key = ""

data_store = {
    "connected": False,
    "last_error": "",
    "server": "",
    "lists": [],           # [{list, address, creation_time, timeout, dynamic, comment}]
    "summary": {},         # {list_name: count}
    "filter_rules": [],    # [{index, disabled, dynamic, comment, chain, action, ...}]
    "nat_rules": [],       # [{index, disabled, dynamic, comment, chain, action, ...}]
}

_lock = threading.Lock()
POOL = ThreadPoolExecutor(4, thread_name_prefix="router")       # automatic blocks (runtime.py)
block_failures = None      # block commands failed in a row; None = none sent since the start (router_watch.py)
block_error = ""
_DETAIL_RE = re.compile(
    r"list=(?P<list>\S+).*?address=(?P<address>\S+).*?"
    r"creation-time=(?P<ct>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})",
    re.DOTALL,
)
_TIMEOUT_RE  = re.compile(r"timeout=(?P<t>\S+)")
_COMMENT_RE  = re.compile(r"comment=(?P<c>.+?)(?=\s+\w+=|\s*$)")
_DYNAMIC_RE  = re.compile(r"dynamic=(?P<d>yes|no)")



def _known_hosts() -> str:
    return os.path.join(conf.DATA_DIR, "known_hosts")

def _run(cmd: str, timeout: int = 10) -> tuple[bool, str]:
    """Run a command on MikroTik via SSH. Returns (ok, output)."""
    full = [
        "ssh", *sshopts.control_opts(), "-i", _ssh_key,
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={timeout}",
        # The first connection stores the host key, later ones verify it (no blind trust).
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=" + _known_hosts(),
        "-o", "LogLevel=ERROR",
        f"{_ssh_user}@{_server}",
        cmd,
    ]
    try:
        r = subprocess.run(full, capture_output=True, text=True, timeout=timeout + 5)
        if r.returncode != 0:
            return False, (r.stderr.strip() or f"exit {r.returncode}")[:200]
        return True, r.stdout
    except Exception as e:
        return False, str(e)[:200]


def _parse_detail(output: str) -> list[dict]:
    """Parse '/ip firewall address-list print detail' output into list of dicts."""
    entries = []
    # Split on entry boundaries — each entry starts with optional flags + number
    blocks = re.split(r'\n(?=\s*\d+ |\s*[DX] )', output)
    for block in blocks:
        block = block.strip()
        if not block or "list=" not in block:
            continue
        # Flatten continuation lines
        flat = " ".join(line.strip() for line in block.splitlines())
        m = _DETAIL_RE.search(flat)
        if not m:
            continue
        tm = _TIMEOUT_RE.search(flat)
        dm = _DYNAMIC_RE.search(flat)
        # In detail output RouterOS writes the comment as ";;; text" before list=
        cm = re.search(r";;;\s*(?P<c>.+?)(?=\s+list=)", flat) or _COMMENT_RE.search(flat)
        entries.append({
            "list":          m.group("list"),
            "address":       m.group("address"),
            "creation_time": m.group("ct"),
            "timeout":       tm.group("t") if tm else "",
            "dynamic":       (dm.group("d") == "yes") if dm else False,
            "comment":       cm.group("c").strip() if cm else "",
            "temporary":     bool(re.match(r"\d*\s*X?D\b", block)),
        })
    return entries


_RULE_KV = re.compile(r'(\S+)=("(?:[^"]*)"|[^\s]+)')
_RULE_INDEX = re.compile(r'^\s*(\d+)\s*([XI D]*)')
_RULE_COMMENT = re.compile(r';;;\s*(.*)')


def _parse_rules(output: str) -> list[dict]:
    """Parse '/ip firewall filter|nat print detail' output."""
    rules = []
    blocks = re.split(r'\n(?=\s*\d+\s)', output)
    for block in blocks:
        block = block.strip()
        if not block:
            continue
        lines = block.splitlines()
        first = lines[0]
        im = _RULE_INDEX.match(first)
        if not im:
            continue
        idx = int(im.group(1))
        flags = im.group(2).upper()
        disabled = 'X' in flags
        dynamic  = 'D' in flags

        comment = ""
        kv_lines = []
        for line in lines:
            cm = _RULE_COMMENT.search(line)
            if cm:
                comment = cm.group(1).strip()
            else:
                kv_lines.append(line)

        flat = " ".join(kv_lines)
        rule = {"index": idx, "disabled": disabled, "dynamic": dynamic, "comment": comment}
        for m in _RULE_KV.finditer(flat):
            key = m.group(1).replace("-", "_")
            val = m.group(2).strip('"')
            rule[key] = val
        rules.append(rule)
    return rules


def poll_once():
    started = time.time()
    ok_al, out_al = _run("/ip firewall address-list print detail")
    ok_f,  out_f  = _run("/ip firewall filter print detail")
    ok_n,  out_n  = _run("/ip firewall nat print detail")
    with _lock:
        if ok_al:
            entries = _parse_detail(out_al)
            summary: dict = {}
            for e in entries:
                summary[e["list"]] = summary.get(e["list"], 0) + 1
            data_store["lists"] = entries
            data_store["summary"] = summary
            data_store["connected"] = True
            data_store["last_error"] = ""
        if ok_f:
            data_store["filter_rules"] = _parse_rules(out_f)
        if ok_n:
            data_store["nat_rules"] = _parse_rules(out_n)
        if not ok_al:
            data_store["connected"] = False
            data_store["last_error"] = out_al
        data_store["pending_blocks"] = len(_pending)
    if ok_al:
        try:
            _sync_blocks(out_al, entries, started)
        except Exception as e:                      # noqa: BLE001 - the poll loop must not die
            print(f"mikrotik: check of the blocks failed: {e!r}", flush=True)
    if ok_al and _pending:
        try:
            retry_pending()
        except Exception as e:                      # noqa: BLE001 - the poll loop must not die
            print(f"mikrotik: retry of queued blocks failed: {e}", flush=True)


def _poll_worker():
    while True:
        poll_once()
        time.sleep(30)


# ── Reboot of the router ─────────────────────────────────────────────────────────────────────────
# Entries with a timeout are not saved by RouterOS, so a reboot silently drops them. Seen by the uptime: it went down,
# or it is shorter than the time since the last look. The blocks still valid are then sent again from blocks.py.
# Without a reboot an entry that left the list was removed on the router, and its record goes too.
RESTORE_BATCH = 100
RESTORE_PER_CYCLE = 1000
RESTORE_TRIES = 3
_push_lock = threading.Lock()          # an unblock must not be overtaken by a restore of the same address
_uptime_warned = False
_LISTED = re.compile(r"\blist=blocked_ips\s+address=(\S+)")


def _adopt(entries) -> None:
    """Once: blocks that were on the router before Alert kept a record."""
    for e in entries:
        ip = _canon_ip(e.get("address", ""))
        if e.get("list") != "blocked_ips" or not ip:
            continue
        seconds = blocks.duration(e.get("timeout"))
        if seconds or (not e.get("timeout") and not e.get("temporary")):
            blocks.record([ip], _clean_comment(e.get("comment")), seconds or 0, keep=True)


def _sync_blocks(out_al: str, entries: list, started: float) -> None:
    present = {_canon_ip(a) for a in _LISTED.findall(" ".join(out_al.split()))}
    if not present and "list=blocked_ips" in out_al:
        return                                  # output of a shape we do not know: conclude nothing from it
    # asked AFTER the list: a reboot between the two shows as a reboot, never as a list emptied by hand
    ok, out = _run(":put [/system resource get uptime]")
    uptime = blocks.duration(out.strip()) if ok else None
    global _uptime_warned
    if uptime is None:
        if ok and not _uptime_warned:
            _uptime_warned = True
            print(f"mikrotik: uptime not understood ({out.strip()[:40]!r}), a restart of the router will not be noticed", flush=True)
        return
    previous = blocks.meta_get("uptime")
    blocks.meta_set("uptime", {"up": uptime, "at": started})
    if blocks.meta_get("adopted") is None and (entries or not present):
        _adopt(entries)
        blocks.meta_set("adopted", True)
    if previous is None:
        return
    if uptime < previous["up"] or uptime + 120 < started - previous["at"]:
        ips = [b["ip"] for b in blocks.valid(started)]
        blocks.meta_set("restore", {"ips": ips, "tries": 0, "left": len(ips)})
        print(f"mikrotik: the router was restarted, {len(ips)} block(s) to check and send again", flush=True)
        return                                  # the list read above may be from before the restart
    restore = blocks.meta_get("restore")
    if restore:
        _restore(restore, present, started)
        return
    gone = [b["ip"] for b in blocks.valid(started)
            if b["seen"] and b["added"] < started - 5 and b["ip"] not in present and b["ip"] not in _pending]
    if gone:
        blocks.forget(gone)


def _restore(state: dict, present: set, now: float) -> None:
    records = {b["ip"]: b for b in blocks.valid(now)}
    left = [ip for ip in state["ips"]
            if ip in records and ip not in present and not is_whitelisted(ip) and _canon_ip(ip) == ip
            and (records[ip]["until"] == 0 or records[ip]["until"] - now >= 1)]
    if len(left) < state["left"]:
        state["tries"] = 0                      # the last round achieved something
    if not left or state["tries"] >= RESTORE_TRIES:
        if left:
            print(f"mikrotik: the router does not take {len(left)} block(s) again, giving up", flush=True)
            blocks.mark_seen(left, False)       # not on the router, but not removed by anybody either
        blocks.meta_set("restore", None)
        return
    state.update(ips=left, left=len(left))
    sent_any = False
    todo = left[:RESTORE_PER_CYCLE]
    for i in range(0, len(todo), RESTORE_BATCH):
        with _push_lock:
            current = {b["ip"]: b for b in blocks.valid()}      # unblocked meanwhile = gone from here
            lines = []
            for ip in todo[i:i + RESTORE_BATCH]:
                b = current.get(ip)
                if not b:
                    continue
                line = f'/ip firewall address-list add list=blocked_ips address="{ip}" comment="{_clean_comment(b["comment"])}"'
                if b["until"]:
                    line += f" timeout={blocks.format_duration(max(1, int(b['until'] - time.time())))}"
                lines.append(line)
            if not lines:
                continue
            ok, out = _run("\n".join(lines), timeout=30)
        if not ok:
            break                               # unreachable: the rest waits for the next round
        sent_any = True
        refused = any(_ROS_ERROR.match(l) and "already have" not in l for l in out.splitlines())
        _note_block(not refused, out)
    if sent_any:
        state["tries"] += 1
    blocks.meta_set("restore", state)


# ── Without the SSH push ([mikrotik] push = false) ──────────────────────────────────────────────
def _fetchable(ip: str) -> bool:
    """What /feed/router hands to the router: public IPv4 only."""
    from app_core import _is_public_ip
    return ":" not in ip and _is_public_ip(ip)


def _record_only(ips: list, comment: str, timeout: str) -> tuple[bool, str]:
    """A block is its record. A timed one leaves an existing record as it is, a permanent one replaces it."""
    if not conf.FEED_ROUTER:
        return False, "router blocking is off: push = false and [feed] router is not on"
    try:
        known = {b["ip"] for b in blocks.valid()
                 if comment.startswith(SHORT) or not b["comment"].startswith(SHORT)} if timeout else set()
    except sqlite3.Error as e:
        return False, f"the block could not be recorded: {e}"
    seconds = blocks.duration(timeout) if timeout else 0
    if not blocks.record(ips, comment, seconds, seen=False, keep=bool(timeout)):
        return False, "the block could not be recorded"
    return True, _ALREADY if all(ip in known for ip in ips) else ""


def current() -> dict:
    """The router's lists for the UI and Sentinel: as read over SSH, without the push Alert's own record."""
    if conf.MIKROTIK_PUSH:
        return data_store
    entries, error = [], ""
    if conf.FEED_ROUTER:
        try:
            now = time.time()
            entries = [{"list": "blocked_ips", "address": b["ip"], "comment": b["comment"], "dynamic": False,
                        "creation_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(b["added"])),
                        "timeout": blocks.format_duration(max(1, int(b["until"] - now))) if b["until"] else ""}
                       for b in blocks.valid(now) if not is_whitelisted(b["ip"])]
        except sqlite3.Error as e:
            error = str(e)
    else:
        error = "push = false and [feed] router is not on: nothing is blocked on the router"
    return {"push": False, "connected": not error, "last_error": error, "server": "/feed/router", "lists": entries,
            "summary": {"blocked_ips": len(entries)} if entries else {}, "filter_rules": [], "nat_rules": [],
            "pending_blocks": 0}


# Whitelist: networks that are never blocked — automatically, manually or in bulk.
# Filled by the app from [mikrotik] auto_block_ignore. It lives here because all
# blocking paths lead here (auto, threat intel, playbook, manual, bulk, countries).
IGNORE: list = []

# Never blocked either, whatever is configured: it would cut off this network or its names, not an attacker.
SHARED_NET = ipaddress.ip_network("100.64.0.0/10")      # addresses of an operator's own network (CGNAT), also of VPNs
PUBLIC_DNS = frozenset(ipaddress.ip_address(x) for x in (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11", "208.67.222.222", "208.67.220.220", "94.140.14.14",
    "94.140.15.15", "193.17.47.1", "185.43.135.1", "86.54.11.1", "86.54.11.201", "2606:4700:4700::1111",
    "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
    "2620:119:35::35", "2620:119:53::53", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2001:148f:ffff::1", "2001:148f:fffe::1"))
RESOLV_CONF, ROUTES = "/etc/resolv.conf", "/proc/net/route"
OWN_KEEP = 60
_own: tuple = (float("-inf"), frozenset())


def _own_addresses() -> frozenset:
    """Addresses this machine lives on: its own, the gateway, the resolvers it uses. Nothing is sent to find them."""
    global _own
    if time.monotonic() - _own[0] < OWN_KEEP:
        return _own[1]
    found = []
    for family, far in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((far, 9))             # UDP: only picks the outgoing address
                found.append(s.getsockname()[0])
        except OSError:
            pass
    try:
        with open(RESOLV_CONF) as f:
            found += [w[1] for w in map(str.split, f) if len(w) > 1 and w[0] == "nameserver"]
    except (OSError, ValueError):
        pass
    try:
        with open(ROUTES) as f:
            found += [str(ipaddress.ip_address(int(w[2], 16).to_bytes(4, "little")))
                      for w in map(str.split, f) if len(w) > 2 and w[1] == "00000000" and w[2] != "00000000"]
    except (OSError, ValueError):
        pass
    _own = (time.monotonic(), frozenset(map(ipaddress.ip_address, filter(_canon_ip, [*found, *conf.PIHOLE_HOSTS]))))
    return _own[1]


def protected(ip) -> str:
    """Why this address must never be blocked, "" = it may be."""
    import app_core
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return ""
    a = getattr(a, "ipv4_mapped", None) or a
    if app_core.HOME_IP and _canon_ip(app_core.HOME_IP) == str(a):
        return "the public address of this network"
    if a in PUBLIC_DNS:
        return "a public DNS resolver"
    if a in _own_addresses():
        return "an address of this machine, its gateway or a DNS resolver it uses"
    if any(a in net for net in conf.TRUSTED_PROXIES):
        return "a reverse proxy from trusted_proxies"
    return "a shared address of an operator (100.64.0.0/10)" if a.version == 4 and a in SHARED_NET else ""


# Exceptions added from the UI ("unblock and never block"), kept next to the data
_exceptions: tuple = (None, frozenset())   # (mtime, canonical addresses)


def _exceptions_path() -> str:
    return os.path.join(conf.DATA_DIR, "never_block.json")


def exceptions() -> list:
    global _exceptions
    try:
        mtime = (_exceptions_path(), os.stat(_exceptions_path()).st_mtime_ns)
    except OSError:
        return []
    if _exceptions[0] != mtime:
        try:
            with open(_exceptions_path()) as f:
                found = frozenset(filter(None, map(_canon_ip, json.load(f))))
        except (OSError, ValueError, TypeError) as e:
            print(f"mikrotik: the list of exceptions cannot be read: {e!r}", flush=True)
            found = _exceptions[1]              # a broken file must not lift the exceptions already known
        _exceptions = (mtime, found)
    return sorted(_exceptions[1])


def set_exception(ip: str, on: bool = True) -> str:
    """Adds (or removes) an address that is never blocked; returns its canonical form, "" when it is none."""
    global _exceptions
    ip = _canon_ip(ip)
    if ip:
        with _lock:
            kept = set(exceptions()) - {ip}
            conf.write_data(_exceptions_path(), json.dumps(sorted(kept | {ip} if on else kept), indent=1))
            _exceptions = (None, frozenset(kept | {ip} if on else kept))     # two writes within a tick share the mtime
    return ip


def is_whitelisted(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if protected(ip) or str(getattr(a, "ipv4_mapped", None) or a) in exceptions():
        return True
    for n in IGNORE:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


# RouterOS reports a command error on stdout with a zero exit code.
_ROS_ERROR = re.compile(
    r"^\s*(?:(?:std |script )?(?:failure|error)\b|value of .* out of range|expected |bad command|syntax error|not enough "
    r"|no permission|no such |out of memory|invalid |input does not match|ambiguous value|unknown parameter|missing value"
    r"|action failed|action timed out|interrupted|cannot |can not |could not |couldn't )", re.M | re.I)


# Values are put into a RouterOS command line, so they are checked here, where every
# blocking path meets: an address must be an IP, the timeout a RouterOS duration and the
# comment only plain characters — a quote or ';' in it used to run any router command.
_TIMEOUT_OK = re.compile(r"^(\d{1,4}[smhdw]){1,4}$")
_COMMENT_BAD = re.compile(r"[^A-Za-z0-9 _.:+@/#-]")


def _canon_ip(ip) -> str:
    """The canonical form of an address, the only form that goes into a router command; "" if not acceptable.
    A zone ID (`%...`) is free text that ipaddress accepts, so it is refused."""
    text = str(ip).strip()
    if "%" in text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _note_block(ok: bool, out: str) -> None:
    global block_failures, block_error
    block_failures = 0 if ok else (block_failures or 0) + 1
    block_error = "" if ok else out


def key_readable() -> bool:
    try:
        with open(_ssh_key, "rb"):
            return True
    except OSError:
        return False


def _ip_ok(ip) -> bool:
    return bool(_canon_ip(ip))


def _clean_comment(comment) -> str:
    return _COMMENT_BAD.sub("_", str(comment or ""))[:64] or "sentinel"


# ── Blocks that could not reach the router ───────────────────────────────────────────────────────
# A block whose SSH call failed (router down, network cut) used to be lost: the address was tried again only if it
# attacked again. It now waits here, is sent when the router answers, is dropped after a day (an attack that old
# no longer matters) and survives a restart. A router that ANSWERED with an error is not queued: it would fail again.
QUEUE_MAX = 500
QUEUE_MAX_AGE = 24 * 3600
_pending: dict = {}                      # ip -> {"comment", "timeout", "ts"}
# After a call that did not get through, new blocks go straight to the queue for a while: during an attack every address
# would otherwise wait for its own timeout. The poll finds out that the router answers again and sends the queue.
DOWN_SECONDS = 60
_down_until = 0.0


def is_pending(ip) -> bool:
    return ip in _pending


def _queue_file() -> str:
    return os.path.join(conf.DATA_DIR, "block_queue.json")


def _save_queue():
    try:
        conf.write_data(_queue_file(), json.dumps(_pending))
    except OSError:
        pass


def _load_queue():
    try:
        with open(_queue_file()) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return
    if isinstance(data, dict):
        for ip, e in data.items():
            ip = _canon_ip(ip)
            if ip and isinstance(e, dict):
                _pending[ip] = {"comment": _clean_comment(e.get("comment")), "timeout": str(e.get("timeout") or ""),
                                "ts": float(e.get("ts") or time.time())}
                if e.get("unblock"):
                    _pending[ip]["unblock"] = True


def _queue_add(ip, comment, timeout):
    with _lock:
        if _pending.get(ip, {}).get("unblock"):
            del _pending[ip]              # the newer wish wins
        if comment.startswith(SHORT) and ip in _pending and not _pending[ip]["comment"].startswith(SHORT):
            return                        # a longer block waits already
        if ip not in _pending:
            _pending[ip] = {"comment": comment, "timeout": timeout, "ts": time.time()}
        else:
            _pending[ip].update(comment=comment, timeout=timeout)
        while len(_pending) > QUEUE_MAX:
            del _pending[min(_pending, key=lambda k: _pending[k]["ts"])]
        _save_queue()


def _queue_discard(*ips):
    with _lock:
        changed = False
        for ip in ips:
            changed = _pending.pop(ip, None) is not None or changed
        if changed:
            _save_queue()


def pending_count() -> int:
    return len(_pending)


def retry_pending() -> int:
    """Sends the queued blocks. Stops at the first one the router cannot be reached for. Returns how many went through."""
    now = time.time()
    with _lock:
        for ip in [k for k, e in _pending.items() if now - e["ts"] > QUEUE_MAX_AGE]:
            del _pending[ip]
        _save_queue()
        todo = sorted(_pending.items(), key=lambda kv: kv[1]["ts"])
    done = 0
    for ip, e in todo:
        if e.get("unblock"):
            ok, _, reached = _send_unblock(ip)
            if not reached:
                break
            _queue_discard(ip)
            done += ok
            continue
        timeout = e["timeout"]
        if e["comment"].startswith(SHORT):      # its time runs while it waits
            left = int((blocks.duration(timeout) or 0) - (time.time() - e["ts"]))
            if left < 1:
                _queue_discard(ip)
                continue
            timeout = blocks.format_duration(left)
        ok, _ = block_ip(ip, e["comment"], timeout, _retry=True)
        if ok:
            done += 1
        elif ip in _pending:
            break                         # the router is still unreachable: do not wait for a timeout on every address
    return done


_ALREADY = "already have such entry"


def already_blocked(out: str) -> bool:
    """True when a successful block_ip() added nothing because the router already had the address."""
    return _ALREADY in (out or "")


# A short block (see honeypot.py) is known by its comment. It never replaces or shortens another block; any other block
# replaces it, so that the router does not keep the short time ("already have such entry").
SHORT = "short-"


_ip_locks = [threading.Lock() for _ in range(16)]     # commands for one address one after another


def shortened(comment: str, timeout: str) -> tuple[str, str]:
    """The short form of a block; one that is not longer anyway stays as it is."""
    seconds = conf.MIKROTIK_SHORT_BLOCK_SECONDS
    if timeout and (blocks.duration(timeout) or 0) <= seconds:
        return comment, timeout
    return SHORT + comment, blocks.format_duration(seconds)


def _drop_short(ip: str) -> str:
    return f'/ip firewall address-list remove [find list=blocked_ips address="{ip}" comment~"^{SHORT}"]'


def block_ip(ip: str, comment: str = "sentinel", timeout: str = "1w", _retry: bool = False) -> tuple[bool, str]:
    """Add IP to MikroTik blocked_ips list. Empty timeout = permanent entry
    (an existing timed one is replaced, otherwise it would release the address on expiry)."""
    ip = _canon_ip(ip)
    if not ip:
        return False, "invalid IP address"
    if timeout and not _TIMEOUT_OK.fullmatch(str(timeout)):
        return False, "invalid timeout"
    comment = _clean_comment(comment)
    if is_whitelisted(ip):
        return False, f"{ip} is whitelisted ({protected(ip) or ('an exception' if _canon_ip(ip) in exceptions() else 'auto_block_ignore')}), not blocking"
    if not conf.MIKROTIK_PUSH:
        if not _fetchable(ip):
            return False, "the router's list takes public IPv4 addresses only"
        return _record_only([ip], comment, timeout)
    add = f'/ip firewall address-list add list=blocked_ips address="{ip}" comment="{comment}"'
    short = comment.startswith(SHORT)
    if timeout:
        cmd = f"{add} timeout={timeout}" if short else f"{_drop_short(ip)}; {add} timeout={timeout}"
    else:
        cmd = f'/ip firewall address-list remove [find list=blocked_ips address="{ip}"]; {add}'
    global _down_until
    if not _retry and time.monotonic() < _down_until:
        ok, out = False, "the router did not answer a moment ago, the block waits in the queue"
    else:
        with _ip_locks[hash(ip) % len(_ip_locks)]:    # a short block must not slip between remove and add
            ok, out = _run(cmd)
        _down_until = 0.0 if ok else time.monotonic() + DOWN_SECONDS
    unreachable = not ok
    if ok and _ROS_ERROR.search(out):
        ok = _ALREADY in out  # already blocked = goal reached
    _note_block(ok, out)
    seconds = blocks.duration(timeout) if timeout else 0          # 0 = permanent
    if (ok or unreachable) and (seconds or not timeout):
        # "already there": the router keeps its own, older timeout - do not stretch the record
        blocks.record([ip], comment, seconds, seen=ok, keep=short or (ok and already_blocked(out)))
    if ok:
        _queue_discard(ip)
        _refresh_soon()
    elif unreachable and not _retry:
        _queue_add(ip, comment, timeout)
    elif _retry and not unreachable:
        _queue_discard(ip)                # the router answered with an error: retrying will not help
    return ok, out


def block_ips_batch(ips: list[str], comment: str = "sentinel-geo", timeout: str = "4w") -> tuple[int, str]:
    """Adds several IPs to blocked_ips with a single SSH call. Returns (ok_count, error)."""
    ips = [c for c in map(_canon_ip, ips) if c and not is_whitelisted(c)]
    if not ips:
        return 0, "no ips"
    if not _TIMEOUT_OK.fullmatch(str(timeout)):
        return 0, "invalid timeout"
    comment = _clean_comment(comment)
    if not conf.MIKROTIK_PUSH:
        ips = [ip for ip in ips if _fetchable(ip)]
        if not ips:
            return 0, "no ips"
        ok, out = _record_only(ips, comment, timeout)
        return (len(ips), "") if ok else (0, out)
    lines = "\n".join(
        f'{_drop_short(ip)}\n/ip firewall address-list add list=blocked_ips address="{ip}" '
        f'comment="{comment}" timeout={timeout}' for ip in ips)
    ok, out = _run(lines, timeout=max(15, len(ips) // 10))
    # A refused command comes with exit code 0; "already have such entry" only says the address is blocked.
    refusal = next((l.strip() for l in (out or "").splitlines() if _ROS_ERROR.match(l) and "already have" not in l), "")
    _note_block(ok and not refusal, out)
    there, error = ips, ""
    if ok and refusal:              # the answer does not say which ones: ask what is on the list
        listed, now_there = _run("/ip firewall address-list print detail")
        present = {_canon_ip(a) for a in _LISTED.findall(" ".join(now_there.split()))} if listed else set()
        there, error = [ip for ip in ips if ip in present], f"the router refused: {refusal}"[:200]
    if there and blocks.duration(timeout):
        blocks.record(there, comment, blocks.duration(timeout), seen=ok, keep=ok and _ALREADY in (out or ""))
    if ok:
        _queue_discard(*ips)
        _refresh_soon()
        return len(there), error
    for ip in ips:
        _queue_add(ip, comment, timeout)
    return 0, out


def unblock_ip(ip: str) -> tuple[bool, str]:
    """Remove IP from blocked_ips list (all matching entries)."""
    ip = _canon_ip(ip)
    if not ip:
        return False, "invalid IP address"
    _queue_discard(ip)                    # whoever unblocks does not want the block to arrive later
    removed = blocks.forget([ip])
    if not conf.MIKROTIK_PUSH:
        return (True, "") if removed else (False, "the block could not be removed from the record")
    ok, out, reached = _send_unblock(ip)
    if not reached:
        with _lock:
            _pending[ip] = {"comment": "", "timeout": "", "ts": time.time(), "unblock": True}
            _save_queue()
    return ok, out


def _send_unblock(ip: str) -> tuple[bool, str, bool]:
    """(removed, what the router said, the router was reached)"""
    with _push_lock:
        ok, out = _run(f'/ip firewall address-list remove [find list=blocked_ips address="{ip}"]')
    if not ok:
        return False, out, False
    if _ROS_ERROR.search(out):            # a refused command comes with exit code 0
        return False, out.strip()[:200], True
    _refresh_soon()
    return True, out, True


def expire_permanent(comment: str, days: int) -> list[str]:
    """Deletes permanent entries with the given comment older than `days`. Returns the addresses."""
    from datetime import datetime, timedelta
    boundary = datetime.now() - timedelta(days=days)
    old = []
    for e in list(current().get("lists") or []):
        if (e.get("list") == "blocked_ips" and e.get("comment") == comment
                and not e.get("timeout") and e.get("address")):
            try:
                if datetime.strptime(e.get("creation_time", ""), "%Y-%m-%d %H:%M:%S") < boundary:
                    old.append(e["address"])
            except ValueError:
                pass
    return [ip for ip in old if unblock_ip(ip)[0]]


REFRESH_GAP = 3                 # seconds: a wave of blocks reads the lists once, not once for every address
_refresh_wanted = False
_refresh_running = False


def _refresh_soon():
    global _refresh_wanted, _refresh_running
    with _lock:
        _refresh_wanted = True
        if _refresh_running:
            return
        _refresh_running = True
    threading.Thread(target=_refresh_worker, daemon=True).start()


def _refresh_worker():
    global _refresh_wanted, _refresh_running
    while True:
        time.sleep(REFRESH_GAP)
        with _lock:
            _refresh_wanted = False
        try:
            _refresh_once()
        except Exception as e:
            print(f"mikrotik: lists not read: {e!r}", flush=True)
        with _lock:
            if not _refresh_wanted:
                _refresh_running = False
                return


def _refresh_once():
    ok_al, out_al = _run("/ip firewall address-list print detail")
    ok_f,  out_f  = _run("/ip firewall filter print detail")
    ok_n,  out_n  = _run("/ip firewall nat print detail")
    with _lock:
        if ok_al:
            entries = _parse_detail(out_al)
            summary: dict = {}
            for e in entries:
                summary[e["list"]] = summary.get(e["list"], 0) + 1
            data_store["lists"] = entries
            data_store["summary"] = summary
            data_store["connected"] = True
            data_store["last_error"] = ""
        if ok_f:
            data_store["filter_rules"] = _parse_rules(out_f)
        if ok_n:
            data_store["nat_rules"] = _parse_rules(out_n)


_PLAIN_COMMENT = re.compile(r'[ !#%-\[\]-~]+')          # printable ASCII that needs no quoting: no " $ \
_RULE_STATE = ("index", "disabled", "dynamic")            # what may differ between two reads of the same rule


def _read_rules(rule_type: str) -> tuple[list, str]:
    ok, out = _run(f"/ip firewall {rule_type} print detail")
    if not ok:
        return [], out
    rules = _parse_rules(out)
    with _lock:
        data_store[f"{rule_type}_rules"] = rules
    return rules, ""


def _same_rule(a: dict, b: dict) -> bool:
    return ({k: v for k, v in a.items() if k not in _RULE_STATE}
            == {k: v for k, v in b.items() if k not in _RULE_STATE})


def toggle_rule(rule_type: str, index: int, enable: bool, seen: dict | None = None) -> tuple[bool, str]:
    """Enable or disable a firewall filter or NAT rule. `seen` is the rule as the user saw it at `index`: nothing is done
    when another one is there now. Success only when the router's list then says so."""
    if not conf.MIKROTIK_PUSH:
        return False, "no SSH to the router (push = false)"
    if rule_type not in ("filter", "nat"):
        return False, "invalid rule_type"
    action = "enable" if enable else "disable"
    try:
        index = int(index)
    except (TypeError, ValueError):
        return False, "invalid index"
    with _push_lock:
        rules, error = _read_rules(rule_type)
        if error:
            return False, error
        rule = next((r for r in rules if r["index"] == index), None)
        if rule is None or (seen is not None and not _same_rule(rule, seen)):
            return False, "the rules on the router changed, look at the list again"
        # by the comment when only this rule has it: a number points elsewhere once a rule is added
        comment = rule.get("comment") or ""
        by_comment = _PLAIN_COMMENT.fullmatch(comment) and sum(r.get("comment") == comment for r in rules) == 1
        target = f'[find comment="{comment}"]' if by_comment else str(index)
        ok, out = _run(f"/ip firewall {rule_type} {action} {target}")
        if not ok or _ROS_ERROR.search(out):
            return False, out.strip()[:200]
        rules, error = _read_rules(rule_type)
        if not any(_same_rule(r, rule) and r["disabled"] != enable for r in rules):
            return False, error or "the router did not change the rule"
    return True, ""


def start(host: str, ssh_user: str, ssh_key: str):
    global _server, _ssh_user, _ssh_key
    _server = host
    _ssh_user = ssh_user
    _ssh_key = ssh_key
    data_store["server"] = host

    if not conf.MIKROTIK_PUSH:
        try:
            os.remove(_queue_file())      # queued blocks are in the record; a later push must not send an unblocked one
        except OSError:
            pass
        try:
            # not to be taken for removed by hand when the push comes back and the router's list lacks them
            blocks.mark_seen([b["ip"] for b in blocks.valid()], False)
        except sqlite3.Error as e:
            print(f"mikrotik: record of blocks not read: {e}", flush=True)
        print("mikrotik: the SSH push is off (push = false), "
              + ("the router fetches /feed/router" if conf.FEED_ROUTER else "and [feed] router is off: NOTHING IS BLOCKED"),
              flush=True)
        return

    if not _server:
        data_store["last_error"] = "No MikroTik host configured — set mikrotik.host in sentinel-alert.conf"
        return

    _load_queue()
    threading.Thread(target=_poll_worker, daemon=True).start()
    print(f"mikrotik: monitoring {_server}" + (f", {len(_pending)} queued block(s)" if _pending else ""))

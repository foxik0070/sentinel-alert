"""MikroTik integration — reads firewall address-lists via SSH, supports block/unblock.

Polls every 30 s. Exposes data_store for the API.
Block adds to 'blocked_ips' list (drop rule already present on the router).
"""
import json
import sshopts
import os
import re
import subprocess
import threading
import time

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
_DETAIL_RE = re.compile(
    r"list=(?P<list>\S+).*?address=(?P<address>\S+).*?"
    r"creation-time=(?P<ct>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})",
    re.DOTALL,
)
_TIMEOUT_RE  = re.compile(r"timeout=(?P<t>\S+)")
_COMMENT_RE  = re.compile(r"comment=(?P<c>.+?)(?=\s+\w+=|\s*$)")
_DYNAMIC_RE  = re.compile(r"dynamic=(?P<d>yes|no)")



def _known_hosts() -> str:
    import conf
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


def _poll_worker():
    while True:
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
        if ok_al and _pending:
            try:
                retry_pending()
            except Exception as e:                      # noqa: BLE001 - the poll loop must not die
                print(f"mikrotik: retry of queued blocks failed: {e}", flush=True)
        time.sleep(30)


# Whitelist: networks that are never blocked — automatically, manually or in bulk.
# Filled by the app from [mikrotik] auto_block_ignore. It lives here because all
# blocking paths lead here (auto, threat intel, playbook, manual, bulk, countries).
IGNORE: list = []


def is_whitelisted(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    for n in IGNORE:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            continue
    return False


# RouterOS reports a command error on stdout with a zero exit code.
_ROS_ERROR = re.compile(r"^(failure:|value of .* out of range|expected |bad command|syntax error)", re.M)


# Values are put into a RouterOS command line, so they are checked here, where every
# blocking path meets: an address must be an IP, the timeout a RouterOS duration and the
# comment only plain characters — a quote or ';' in it used to run any router command.
_TIMEOUT_OK = re.compile(r"^(\d{1,4}[smhdw]){1,4}$")
_COMMENT_BAD = re.compile(r"[^A-Za-z0-9 _.:+@/#-]")


def _ip_ok(ip) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(ip).strip())
        return True
    except ValueError:
        return False


def _clean_comment(comment) -> str:
    return _COMMENT_BAD.sub("_", str(comment or ""))[:64] or "sentinel"


# ── Blocks that could not reach the router ───────────────────────────────────────────────────────
# A block whose SSH call failed (router down, network cut) used to be lost: the address was tried again only if it
# attacked again. It now waits here, is sent when the router answers, is dropped after a day (an attack that old
# no longer matters) and survives a restart. A router that ANSWERED with an error is not queued: it would fail again.
QUEUE_MAX = 500
QUEUE_MAX_AGE = 24 * 3600
_pending: dict = {}                      # ip -> {"comment", "timeout", "ts"}


def _queue_file() -> str:
    import conf
    return os.path.join(conf.DATA_DIR, "block_queue.json")


def _save_queue():
    try:
        tmp = _queue_file() + ".tmp"
        with open(tmp, "w") as f:
            json.dump(_pending, f)
        os.replace(tmp, _queue_file())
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
            if isinstance(e, dict) and _ip_ok(ip):
                _pending[ip] = {"comment": _clean_comment(e.get("comment")), "timeout": str(e.get("timeout") or ""),
                                "ts": float(e.get("ts") or time.time())}


def _queue_add(ip, comment, timeout):
    with _lock:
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
        ok, _ = block_ip(ip, e["comment"], e["timeout"], _retry=True)
        if ok:
            done += 1
        elif ip in _pending:
            break                         # the router is still unreachable: do not wait for a timeout on every address
    return done


def block_ip(ip: str, comment: str = "sentinel", timeout: str = "1w", _retry: bool = False) -> tuple[bool, str]:
    """Add IP to MikroTik blocked_ips list. Empty timeout = permanent entry
    (an existing timed one is replaced, otherwise it would release the address on expiry)."""
    ip = str(ip).strip()
    if not _ip_ok(ip):
        return False, "invalid IP address"
    if timeout and not _TIMEOUT_OK.match(str(timeout)):
        return False, "invalid timeout"
    comment = _clean_comment(comment)
    if is_whitelisted(ip):
        return False, f"{ip} is whitelisted (auto_block_ignore), not blocking"
    add = f'/ip firewall address-list add list=blocked_ips address="{ip}" comment="{comment}"'
    if timeout:
        cmd = f"{add} timeout={timeout}"
    else:
        cmd = f'/ip firewall address-list remove [find list=blocked_ips address="{ip}"]; {add}'
    ok, out = _run(cmd)
    unreachable = not ok
    if ok and _ROS_ERROR.search(out):
        ok = "already have such entry" in out  # already blocked = goal reached
    if ok:
        _queue_discard(ip)
        # Trigger immediate refresh
        threading.Thread(target=_refresh_once, daemon=True).start()
    elif unreachable and not _retry:
        _queue_add(ip, comment, timeout)
    elif _retry and not unreachable:
        _queue_discard(ip)                # the router answered with an error: retrying will not help
    return ok, out


def block_ips_batch(ips: list[str], comment: str = "sentinel-geo", timeout: str = "4w") -> tuple[int, str]:
    """Adds several IPs to blocked_ips with a single SSH call. Returns (ok_count, error)."""
    ips = [str(ip).strip() for ip in ips if ip and _ip_ok(ip) and not is_whitelisted(ip)]
    if not ips:
        return 0, "no ips"
    if not _TIMEOUT_OK.match(str(timeout)):
        return 0, "invalid timeout"
    comment = _clean_comment(comment)
    lines = "\n".join(
        f'/ip firewall address-list add list=blocked_ips address="{ip}" '
        f'comment="{comment}" timeout={timeout}' for ip in ips)
    ok, out = _run(lines, timeout=max(15, len(ips) // 10))
    if ok:
        _queue_discard(*ips)
        threading.Thread(target=_refresh_once, daemon=True).start()
        return len(ips), ""
    for ip in ips:
        _queue_add(ip, comment, timeout)
    return 0, out


def unblock_ip(ip: str) -> tuple[bool, str]:
    """Remove IP from blocked_ips list (all matching entries)."""
    ip = str(ip).strip()
    if not _ip_ok(ip):
        return False, "invalid IP address"
    _queue_discard(ip)                    # whoever unblocks does not want the block to arrive later
    ok, out = _run(f'/ip firewall address-list remove [find list=blocked_ips address="{ip}"]')
    if ok:
        threading.Thread(target=_refresh_once, daemon=True).start()
    return ok, out


def expire_permanent(comment: str, days: int) -> list[str]:
    """Deletes permanent entries with the given comment older than `days`. Returns the addresses."""
    from datetime import datetime, timedelta
    boundary = datetime.now() - timedelta(days=days)
    old = []
    for e in list(data_store.get("lists") or []):
        if (e.get("list") == "blocked_ips" and e.get("comment") == comment
                and not e.get("timeout") and e.get("address")):
            try:
                if datetime.strptime(e.get("creation_time", ""), "%Y-%m-%d %H:%M:%S") < boundary:
                    old.append(e["address"])
            except ValueError:
                pass
    return [ip for ip in old if unblock_ip(ip)[0]]


def _refresh_once():
    time.sleep(1)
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


def toggle_rule(rule_type: str, index: int, enable: bool) -> tuple[bool, str]:
    """Enable or disable a firewall filter or NAT rule by index."""
    if rule_type not in ("filter", "nat"):
        return False, "invalid rule_type"
    action = "enable" if enable else "disable"
    try:
        index = int(index)
    except (TypeError, ValueError):
        return False, "invalid index"
    cmd = f"/ip firewall {rule_type} {action} {index}"
    ok, out = _run(cmd)
    if ok:
        threading.Thread(target=_refresh_once, daemon=True).start()
    return ok, out


def start(host: str, ssh_user: str, ssh_key: str):
    global _server, _ssh_user, _ssh_key
    _server = host
    _ssh_user = ssh_user
    _ssh_key = ssh_key
    data_store["server"] = host

    if not _server:
        data_store["last_error"] = "No MikroTik host configured — set mikrotik.host in sentinel-alert.conf"
        return

    _load_queue()
    threading.Thread(target=_poll_worker, daemon=True).start()
    print(f"mikrotik: monitoring {_server}" + (f", {len(_pending)} queued block(s)" if _pending else ""))

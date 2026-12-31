"""Threat-intel blocklist import.

Downloads public blocklists (blocklist.de, Spamhaus DROP, FireHOL level1),
keeps a set of "known bad" IPs and prefixes and provides is_known_bad(ip).
Updated every 6 h in the background.
"""
import ipaddress
import json
import threading
import time
import urllib.request

# name → URL (plain text, one IP/CIDR per line; comments ; or #)
FEEDS = {
    "blocklist.de": "https://lists.blocklist.de/lists/all.txt",
    "spamhaus-drop": "https://www.spamhaus.org/drop/drop.txt",
    "firehol-1": "https://iplists.firehol.org/files/firehol_level1.netset",
}

MIN_PREFIX = {4: 8, 6: 16}      # wider networks of a list are not taken

_lock = threading.Lock()
_ips: set = set()          # exact IPs
_nets: list = []           # ipaddress.ip_network prefixes
_meta: dict = {"enabled": False, "count": 0, "sources": {}, "updated": None}
_cache: dict = {}          # source -> {"ips", "nets", "updated"}: the last GOOD download of each feed


def configure(enabled: bool):
    _meta["enabled"] = bool(enabled)


def _parse(text: str):
    ips, nets = set(), []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in ";#":
            continue
        token = line.split(";")[0].split()[0].strip()
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if net.prefixlen >= MIN_PREFIX[net.version]:    # 0.0.0.0/0 in a list would make everybody known bad
                    nets.append(net)
            else:
                ipaddress.ip_address(token)
                ips.add(token)
        except ValueError:
            continue
    return ips, nets


def _fetch():
    all_ips, all_nets, sources, detail = set(), [], {}, {}
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    for name, url in FEEDS.items():
        error = ""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sentinel-alert"})
            with urllib.request.urlopen(req, timeout=20) as r:
                ips, nets = _parse(r.read().decode("utf-8", "ignore"))
            if not ips and not nets:        # a maintenance page answered with 200
                raise ValueError("no entries in the answer")
            _cache[name] = {"ips": ips, "nets": nets, "updated": now}
            sources[name] = len(ips) + len(nets)
        except Exception as e:
            error = str(e)[:200]
            sources[name] = f"error: {e}"
        # A feed that fails keeps its last good entries (one outage must not empty the list) and says so.
        c = _cache.get(name)
        if c:
            all_ips |= c["ips"]
            all_nets += c["nets"]
        detail[name] = {"count": len(c["ips"]) + len(c["nets"]) if c else 0, "updated": c["updated"] if c else None,
                        "ok": not error, "error": error}
    # MISP feed (optional) — attributes of type ip-src/ip-dst via REST
    import conf as _conf
    if _conf.MISP_URL and _conf.MISP_KEY:
        try:
            body = json.dumps({"returnFormat": "json", "type": ["ip-src", "ip-dst"]}).encode()
            req = urllib.request.Request(
                _conf.MISP_URL.rstrip("/") + "/attributes/restSearch", data=body,
                headers={"Authorization": _conf.MISP_KEY, "Accept": "application/json",
                         "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=25) as r:
                data = json.loads(r.read())
            attrs = data.get("response", {}).get("Attribute", [])
            # values may be networks ("192.0.2.0/24") or composite ("address|port")
            ips, nets = _parse("\n".join(str(a.get("value", "")).split("|")[0] for a in attrs))
            all_ips |= ips
            all_nets += nets
            cnt = len(ips) + len(nets)
            sources["misp"] = cnt
            detail["misp"] = {"count": cnt, "updated": now, "ok": True, "error": ""}
        except Exception as e:
            sources["misp"] = f"error: {e}"
            detail["misp"] = {"count": 0, "updated": None, "ok": False, "error": str(e)[:200]}
    with _lock:
        _ips.clear()
        _ips.update(all_ips)
        _nets.clear()
        _nets.extend(all_nets)
        _meta["count"] = len(all_ips) + len(all_nets)
        _meta["sources"] = sources
        _meta["sources_detail"] = detail
        _meta["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    print(f"threatintel: loaded {_meta['count']} entries {sources}")


def is_known_bad(ip: str) -> bool:
    if not _meta["enabled"] or not ip:
        return False
    with _lock:
        if ip in _ips:
            return True
        if not _nets:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in _nets)


def stats() -> dict:
    with _lock:
        return dict(_meta)


def start(enabled: bool):
    configure(enabled)
    if not enabled:
        return

    def _worker():
        while True:
            _fetch()
            time.sleep(6 * 3600)

    threading.Thread(target=_worker, daemon=True).start()

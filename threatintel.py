"""Threat-intel blocklist import.

Downloads public blocklists (blocklist.de, Spamhaus DROP, FireHOL level1),
keeps a set of "known bad" IPs and prefixes and provides is_known_bad(ip).
Updated every 6 h in the background.
"""
import bisect
import ipaddress
import json
import os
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
MAX_FEED = 20 * 1024 * 1024     # bytes of one list; the ones above are a few MB


def _read(response, limit=MAX_FEED) -> bytes:
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"the answer is larger than {limit // (1024 * 1024)} MB")
    return data

_lock = threading.Lock()
_ips: set = set()          # exact IPs
_nets: list = []           # ipaddress.ip_network prefixes
_ranges: dict = {}         # version -> (starts, ends) of the merged networks, for bisect
_ranges_of: list = []      # the networks _ranges was built from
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


def _merged(nets) -> dict:
    out = {}
    for version in (4, 6):
        starts, ends = [], []
        for net in sorted((n for n in nets if n.version == version), key=lambda n: int(n.network_address)):
            first, last = int(net.network_address), int(net.broadcast_address)
            if starts and first <= ends[-1] + 1:
                ends[-1] = max(ends[-1], last)
            else:
                starts.append(first)
                ends.append(last)
        out[version] = (starts, ends)
    return out


def _cache_path() -> str:
    import conf as _conf
    return os.path.join(_conf.DATA_DIR, "threatintel.json")


def _save_cache():
    """The last good lists, so that a restart without network does not start with none."""
    import conf as _conf
    try:
        _conf.write_data(_cache_path(), json.dumps(
            {name: {"ips": sorted(c["ips"]), "nets": [str(n) for n in c["nets"]], "updated": c["updated"]}
             for name, c in _cache.items()}))
    except OSError as e:
        print(f"threatintel: the lists are not saved: {e}")


def _load_cache():
    try:
        with open(_cache_path(), encoding="utf-8") as f:
            data = json.loads(_read(f, 3 * MAX_FEED))
        for name, c in data.items():
            if name in FEEDS:
                ips, nets = _parse("\n".join(c["ips"] + c["nets"]))
                _cache[name] = {"ips": ips, "nets": nets, "updated": c["updated"]}
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"threatintel: the saved lists are not used: {e}")
        return
    with _lock:
        for c in _cache.values():
            _ips.update(c["ips"])
            _nets.extend(c["nets"])
        _meta["count"] = len(_ips) + len(_nets)
        _meta["sources"] = {n: len(c["ips"]) + len(c["nets"]) for n, c in _cache.items()}
        _meta["updated"] = max((c["updated"] for c in _cache.values()), default=None)


def _fetch():
    all_ips, all_nets, sources, detail = set(), [], {}, {}
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    for name, url in FEEDS.items():
        error = ""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "sentinel-alert"})
            with urllib.request.urlopen(req, timeout=20) as r:
                ips, nets = _parse(_read(r).decode("utf-8", "ignore"))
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
                data = json.loads(_read(r, 2 * MAX_FEED))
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
    if any(d.get("ok") for d in detail.values()):
        _save_cache()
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
        if _ranges_of != _nets:             # built again after the lists changed
            _ranges.clear()
            _ranges.update(_merged(_nets))
            _ranges_of[:] = _nets
        starts, ends = _ranges[addr.version]
        i = bisect.bisect_right(starts, int(addr)) - 1
        return i >= 0 and int(addr) <= ends[i]


def stats() -> dict:
    with _lock:
        return dict(_meta)


def start(enabled: bool):
    configure(enabled)
    if not enabled:
        return

    def _worker():
        _load_cache()
        while True:
            _fetch()
            time.sleep(6 * 3600)

    threading.Thread(target=_worker, daemon=True).start()

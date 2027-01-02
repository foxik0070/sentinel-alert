"""Indicators of compromise from the honeypot: attacking addresses, TLS fingerprints (JA3), captured commands, URLs.

Built from rows of the `attacks` table (see honeypot.py: the part of the payload in brackets holds `ja3=`, `login=`,
`cmd=` entries separated by " | "). Private and whitelisted (`auto_block_ignore`) addresses are never exported, so the
list can be handed to a firewall or another organisation without exposing the own network.
"""
import csv
import hashlib
import io
import re

_BRACKET = re.compile(r"^\[(.*?)\] ", re.DOTALL)
_JA3 = re.compile(r"ja3=([0-9a-f]{32})")
_URL = re.compile(r"https?://[^\s'\"<>|;]+")
MAX_COMMANDS = 500
BROWSER_LIKE = "browser-like"        # honeypot.BROWSER_LIKE


def _entries(payload: str):
    m = _BRACKET.match(payload or "")
    return [e.strip() for e in m.group(1).replace("]\u00a0", "] ").split(" | ")] if m else []


def build(rows, is_public, ignored) -> dict:
    ips, ja3, cmds = {}, {}, {}
    rows = list(rows)
    # an address with browser-like sessions only may be an innocent visitor of a web page
    # (the proxy, protocol https, sees TLS only, which any web page can cause)
    solid = {r.get("src_ip") for r in rows
             if r.get("protocol") != "https" and _entries(r.get("payload", ""))[:1] != [BROWSER_LIKE]}
    for r in rows:
        ip = r.get("src_ip") or ""
        if not ip or ip not in solid or not is_public(ip) or ignored(ip):
            continue
        a = ips.setdefault(ip, {"ip": ip, "hits": 0, "protocols": set(), "country": r.get("country") or "",
                                "first_seen": r["ts"], "last_seen": r["ts"]})
        a["hits"] += 1
        a["protocols"].add(r.get("protocol") or "")
        a["first_seen"], a["last_seen"] = min(a["first_seen"], r["ts"]), max(a["last_seen"], r["ts"])
        for e in _entries(r.get("payload", "")):
            m = _JA3.fullmatch(e) if e.startswith("ja3=") else None
            if m:
                ja3[m.group(1)] = ja3.get(m.group(1), 0) + 1
            elif e.startswith("cmd=") and r.get("protocol") == "ssh":
                c = e[4:].strip()[:300]
                if c:
                    cmds[c] = cmds.get(c, 0) + 1
    urls = sorted({u for c in cmds for u in _URL.findall(c)})
    return {
        "ips": sorted(({**a, "protocols": sorted(a["protocols"] - {""})} for a in ips.values()), key=lambda x: -x["hits"]),
        "ja3": [{"hash": h, "hits": n} for h, n in sorted(ja3.items(), key=lambda x: -x[1])],
        "commands": [{"command": c, "sha256": hashlib.sha256(c.encode()).hexdigest(), "hits": n}
                     for c, n in sorted(cmds.items(), key=lambda x: -x[1])[:MAX_COMMANDS]],
        "urls": urls,
    }


def _safe(v) -> str:
    """A spreadsheet runs a cell that starts with = + - @ as a formula; attackers control these values."""
    v = str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def to_csv(d: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["type", "value", "hits", "first_seen", "last_seen", "detail"])
    for i in d["ips"]:
        w.writerow(["ip", i["ip"], i["hits"], i["first_seen"], i["last_seen"], _safe(",".join(i["protocols"]) + " " + i["country"]).strip()])
    for j in d["ja3"]:
        w.writerow(["ja3", j["hash"], j["hits"], "", "", ""])
    for c in d["commands"]:
        w.writerow(["command", _safe(c["command"]), c["hits"], "", "", c["sha256"]])
    for u in d["urls"]:
        w.writerow(["url", _safe(u), "", "", "", ""])
    return out.getvalue()

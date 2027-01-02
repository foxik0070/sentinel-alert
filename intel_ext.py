"""External IP intelligence lookups — AbuseIPDB, VirusTotal, Shodan, GreyNoise.

Each runs only when an API key is configured (otherwise returns {configured: False}).
Called synchronously from a thread pool; they never raise.
"""
import json
import time
import urllib.error
import urllib.request
import urllib.parse

import conf


MAX_ANSWER = 2 * 1024 * 1024


def _get(url: str, headers: dict, timeout: int = 10):
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(MAX_ANSWER + 1)
        if len(data) > MAX_ANSWER:
            return {"error": "the answer is too large"}
        return json.loads(data)
    except urllib.error.HTTPError as e:
        return {"error": str(e)[:100], "quota": True} if e.code == 429 else {"error": str(e)[:100]}
    except Exception as e:
        return {"error": str(e)[:100]}


def abuseipdb(ip: str) -> dict:
    if not conf.ABUSEIPDB_KEY:
        return {"configured": False}
    d = _get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90",
             {"Key": conf.ABUSEIPDB_KEY, "Accept": "application/json"})
    data = d.get("data", {})
    return {"configured": True, "score": data.get("abuseConfidenceScore"),
            "reports": data.get("totalReports"), "usage": data.get("usageType"),
            "tor": data.get("isTor"), "error": d.get("error"), "quota": d.get("quota", False)}


def virustotal(ip: str) -> dict:
    if not conf.VIRUSTOTAL_KEY:
        return {"configured": False}
    d = _get(f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(ip)}",
             {"x-apikey": conf.VIRUSTOTAL_KEY})
    stats = d.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"configured": True, "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"), "harmless": stats.get("harmless"),
            "error": d.get("error"), "quota": d.get("quota", False)}


def shodan(ip: str) -> dict:
    if not conf.SHODAN_KEY:
        return {"configured": False}
    d = _get(f"https://api.shodan.io/shodan/host/{urllib.parse.quote(ip)}?key={conf.SHODAN_KEY}", {})
    return {"configured": True, "ports": d.get("ports"), "os": d.get("os"),
            "org": d.get("org"), "tags": d.get("tags"), "error": d.get("error"), "quota": d.get("quota", False)}


def greynoise(ip: str) -> dict:
    if not conf.GREYNOISE_KEY:
        return {"configured": False}
    d = _get(f"https://api.greynoise.io/v3/community/{urllib.parse.quote(ip)}",
             {"key": conf.GREYNOISE_KEY, "Accept": "application/json"})
    return {"configured": True, "classification": d.get("classification"),
            "name": d.get("name"), "noise": d.get("noise"), "riot": d.get("riot"),
            "error": d.get("error"), "quota": d.get("quota", False)}


def report_abuse(ip: str, categories: str, comment: str) -> tuple:
    """Sends one report to AbuseIPDB: (ok, error)."""
    if not conf.ABUSEIPDB_KEY:
        return False, "no AbuseIPDB key is configured"
    data = urllib.parse.urlencode({"ip": ip, "categories": categories, "comment": comment[:1000]}).encode()
    try:
        req = urllib.request.Request("https://api.abuseipdb.com/api/v2/report", data=data,
                                     headers={"Key": conf.ABUSEIPDB_KEY, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            r.read(MAX_ANSWER)
        return True, ""
    except urllib.error.HTTPError as e:
        return False, "reported a moment ago, or the quota is used up" if e.code == 429 else f"HTTP {e.code}"
    except Exception as e:
        return False, type(e).__name__


CACHE_SECONDS = 86400       # an answer is used again for a day
QUOTA_PAUSE = 3600          # a service that says its quota is used up is left alone this long
_cache: dict = {}           # (service, ip) -> (time, answer)
_paused: dict = {}          # service -> time


def _lookup(name: str, fn, ip: str) -> dict:
    now = time.time()
    hit = _cache.get((name, ip))
    if hit and now - hit[0] < CACHE_SECONDS:
        return {**hit[1], "cached": True}
    if now - _paused.get(name, 0) < QUOTA_PAUSE:
        return {"configured": True, "error": "quota", "quota": True}
    answer = fn(ip)
    if answer.get("quota"):
        _paused[name] = now
    elif answer.get("configured") and not answer.get("error"):
        if len(_cache) >= 1000:
            del _cache[next(iter(_cache))]
        _cache[(name, ip)] = (now, answer)
    return answer


def enrich_all(ip: str) -> dict:
    """Runs all configured lookups."""
    return {fn.__name__: _lookup(fn.__name__, fn, ip) for fn in (abuseipdb, virustotal, shodan, greynoise)}

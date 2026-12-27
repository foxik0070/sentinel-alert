"""Monthly refresh of the free DB-IP ASN Lite database (data/dbip-asn.mmdb, CC BY 4.0, https://db-ip.com).

Only a file that is already there and in use is refreshed: nothing is downloaded when GeoLite2-ASN.mmdb is used or when
there is no provider database at all. At most one check a day, also across restarts; the month of the database is known
locally, so nothing is asked until a newer month can exist. Any failure keeps the old file.
"""
import gzip
import os
import random
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import conf
import geoip
import tlsctx

URL = "https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz"
STATE_PATH = os.path.join(conf.DATA_DIR, "dbip-asn.state")   # content = month last installed, mtime = last check
MAX_BYTES = 64 * 1024 * 1024      # unpacked; the database has about 10 MB
CHUNK = 64 * 1024
DAY = 86400
PROBE_IP = "8.8.8.8"              # a public resolver that every ASN database knows

_failing = False


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirect to an address without HTTPS refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_url(url):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tlsctx.make()), _HttpsOnly)
    return opener.open(urllib.request.Request(url, headers={"User-Agent": "sentinel-alert"}), timeout=30)


def _download(month, dest):
    """Unpacks the database of the month into dest, piece by piece. False = that month is not published (yet)."""
    try:
        resp = _open_url(URL.format(month=month))
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 404:
            return False
        raise
    size = 0
    with resp, gzip.GzipFile(fileobj=resp) as src, open(dest, "wb") as out:
        while chunk := src.read(CHUNK):
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError(f"the unpacked database is over {MAX_BYTES // 1024 // 1024} MB")
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    return True


def _open_checked(path):
    """Reader of a downloaded file, or an exception when it is not a working ASN database."""
    import geoip2.database
    reader = geoip2.database.Reader(path)
    try:
        kind = reader.metadata().database_type
        if "DBIP-ASN" not in kind:
            raise ValueError(f"unexpected database type {kind[:60]!r}")
        if not reader.asn(PROBE_IP).autonomous_system_number:
            raise ValueError("a known address has no provider in it")
    except Exception:
        reader.close()
        raise
    return reader


def _installed_month():
    """Month (YYYY-MM) of the database in use; empty when the file cannot be read, so that it is replaced."""
    import geoip2.database
    try:
        with geoip2.database.Reader(geoip.DBIP_PATH) as r:
            built = datetime.fromtimestamp(r.metadata().build_epoch, timezone.utc).strftime("%Y-%m")
    except Exception:
        return ""
    try:
        with open(STATE_PATH, encoding="ascii") as f:
            return max(built, f.read(7))
    except (OSError, ValueError):
        return built


def _write_state(month):
    with open(STATE_PATH, "w", encoding="ascii") as f:
        f.write(month)


def in_use():
    return os.path.exists(geoip.DBIP_PATH) and not os.path.exists(geoip.GEOLITE_ASN_PATH)


def refresh(now=None):
    """One check. Returns the month that was installed, or None when there is nothing newer. Raises on failure."""
    now = now or datetime.now(timezone.utc)
    have = _installed_month()
    _write_state(have)                      # first of all: also a failed check counts as today's
    this = now.strftime("%Y-%m")
    previous = (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    wanted = [m for m in (this, previous) if m > have]
    part = geoip.DBIP_PATH + ".part"
    try:
        for month in wanted:
            if _download(month, part):
                reader = _open_checked(part)
                os.replace(part, geoip.DBIP_PATH)
                geoip.use_dbip_asn(reader)
                _write_state(month)
                return month
    finally:
        try:
            os.unlink(part)
        except OSError:
            pass
    if previous in wanted:                  # the new month may be late, the one before it may not
        raise ValueError(f"no database is published for {this} or {previous}")
    return None


def _check():
    """refresh() with one log line for a success and one for a series of failures (an installation without internet)."""
    global _failing
    try:
        month = refresh()
    except Exception as e:
        if not _failing:
            print(f"asn_refresh: the provider database was not refreshed, the old file stays in use: {type(e).__name__}: "
                  f"{str(e)[:200]} (tried again daily, not logged again; [geoip] asn_refresh = false turns it off)")
        _failing = True
        return
    _failing = False
    if month:
        print(f"asn_refresh: provider database {month} installed (IP Geolocation by DB-IP, https://db-ip.com)")


def _wait():
    """Seconds to the next check: a day and up to 4 hours after the last one, never right after the start."""
    try:
        since = max(0.0, time.time() - os.path.getmtime(STATE_PATH))    # a clock set back must not postpone it for years
    except OSError:
        since = DAY
    return max(DAY - since, 300) + random.uniform(0, 4 * 3600)


def start(enabled: bool):
    if not enabled:
        return

    def _worker():
        while True:
            time.sleep(_wait())
            if in_use():
                _check()

    threading.Thread(target=_worker, daemon=True, name="asn-refresh").start()

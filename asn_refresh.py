"""Monthly refresh of the free DB-IP Lite databases: providers (data/dbip-asn.mmdb) and cities (data/GeoLite2-City.mmdb
when its content is from DB-IP). CC BY 4.0, https://db-ip.com.

Only a file that is already there and in use is refreshed: nothing is downloaded over a MaxMind file or when there is no
database at all. At most one check a day for each, also across restarts; the month of the database is known locally, so
nothing is asked until a newer month can exist. Any failure keeps the old file.
"""
import gzip
import os
import random
import shutil
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import conf
import geoip
import tlsctx

URL = "https://download.db-ip.com/free/dbip-{name}-lite-{month}.mmdb.gz"
CHUNK = 64 * 1024
SYNC_EVERY = 8 * 1024 * 1024      # written out in small parts: one long flush would hold up everything else on an SD card
DAY = 86400
PROBE_IP = "8.8.8.8"              # a public resolver that every ASN database knows


@dataclass(frozen=True)
class Database:
    name: str           # in the address of the download and in the state file
    label: str
    kind: str           # beginning of the type written in the file
    max_bytes: int      # unpacked

    @property
    def path(self):
        return geoip.DBIP_PATH if self.name == "asn" else geoip.GEOIP_PATH

    @property
    def state_path(self):                            # content = month last installed, mtime = last check
        return os.path.join(conf.DATA_DIR, f"dbip-{self.name}.state")


ASN = Database("asn", "provider", "DBIP-ASN-Lite", 64 * 1024 * 1024)            # has about 10 MB
CITY = Database("city", "city", "DBIP-City-Lite", 512 * 1024 * 1024)            # has about 125 MB

_failing = set()


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirect to an address without HTTPS refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_url(url):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tlsctx.make()), _HttpsOnly)
    return opener.open(urllib.request.Request(url, headers={"User-Agent": "sentinel-alert"}), timeout=30)


def _download(db, month, dest):
    """Unpacks the database of the month into dest, piece by piece. False = that month is not published (yet)."""
    try:
        resp = _open_url(URL.format(name=db.name, month=month))
    except urllib.error.HTTPError as e:
        e.close()
        if e.code == 404:
            return False
        raise
    size = synced = 0
    if os.path.lexists(dest):           # left by a stop in the middle, or a link somebody planted
        os.unlink(dest)
    with resp, gzip.GzipFile(fileobj=resp) as src, open(dest, "xb") as out:
        while chunk := src.read(CHUNK):
            size += len(chunk)
            if size > db.max_bytes:
                raise ValueError(f"the unpacked database is over {db.max_bytes // 1024 // 1024} MB")
            out.write(chunk)
            if size - synced >= SYNC_EVERY:
                out.flush()
                os.fsync(out.fileno())
                synced = size
        out.flush()
        os.fsync(out.fileno())
    return True


def _open_checked(db, path):
    """Reader of a downloaded file, or an exception when it is not a working database of that kind."""
    import geoip2.database
    reader = geoip2.database.Reader(path)
    try:
        kind = reader.metadata().database_type
        if not kind.startswith(db.kind):
            raise ValueError(f"unexpected database type {kind[:60]!r}")
        if db is ASN and not reader.asn(PROBE_IP).autonomous_system_number:
            raise ValueError("a known address has no provider in it")
        if db is CITY and not reader.city(PROBE_IP).country.iso_code:
            raise ValueError("a known address has no country in it")
    except Exception:
        reader.close()
        raise
    return reader


def _installed_month(db):
    """Month (YYYY-MM) of the database in use; empty when the file cannot be read, so that it is replaced."""
    import geoip2.database
    try:
        with geoip2.database.Reader(db.path) as r:
            built = datetime.fromtimestamp(r.metadata().build_epoch, timezone.utc).strftime("%Y-%m")
    except Exception:
        return ""
    try:
        with open(db.state_path, encoding="ascii") as f:
            return max(built, f.read(7))
    except (OSError, ValueError):
        return built


def _write_state(db, month):
    conf.write_data(db.state_path, month)


def in_use(db):
    if db is ASN:
        return os.path.exists(geoip.DBIP_PATH) and not os.path.exists(geoip.GEOLITE_ASN_PATH)
    # The city database has one file name for both sources. One that cannot be read may be from MaxMind: leave it alone.
    import geoip2.database
    try:
        with geoip2.database.Reader(geoip.GEOIP_PATH) as r:
            return r.metadata().database_type.startswith(db.kind)
    except Exception:
        return False


def refresh(db, now=None):
    """One check. Returns the month that was installed, or None when there is nothing newer. Raises on failure."""
    now = now or datetime.now(timezone.utc)
    have = _installed_month(db)
    _write_state(db, have)                      # first of all: also a failed check counts as today's
    this = now.strftime("%Y-%m")
    previous = (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    wanted = [m for m in (this, previous) if m > have]
    if wanted:                              # the new file is written next to the old one; never fill the disk
        need, free = 3 * os.path.getsize(db.path), shutil.disk_usage(os.path.dirname(db.path)).free
        if free < need:
            raise ValueError(f"only {free // 1024 // 1024} MB of disk space free, {need // 1024 // 1024} MB wanted")
    part = db.path + ".part"
    try:
        for month in wanted:
            try:
                if not _download(db, month, part):
                    continue
                reader = _open_checked(db, part)
            except (ValueError, RuntimeError):     # published, but not usable: not downloaded again every day
                _write_state(db, month)
                raise
            if not in_use(db):                     # somebody installed another database during the download
                reader.close()
                return None
            os.replace(part, db.path)
            (geoip.use_dbip_asn if db is ASN else geoip.use_city)(reader)
            _write_state(db, month)
            return month
    finally:
        try:
            os.unlink(part)
        except OSError:
            pass
    if previous in wanted:                  # the new month may be late, the one before it may not
        raise ValueError(f"no database is published for {this} or {previous}")
    return None


def _check(db):
    """refresh() with one log line for a success and one for a series of failures (an installation without internet)."""
    try:
        month = refresh(db)
    except Exception as e:
        if db.name not in _failing:
            print(f"asn_refresh: the {db.label} database was not refreshed, the old file stays in use: {type(e).__name__}: "
                  f"{str(e)[:200]} (tried again daily, not logged again; [geoip] {db.name}_refresh = false turns it off)")
        _failing.add(db.name)
        return
    _failing.discard(db.name)
    if month:
        print(f"asn_refresh: {db.label} database {month} installed (IP Geolocation by DB-IP, https://db-ip.com)")


def _wait(db):
    """Seconds to the next check: a day and up to 4 hours after the last one, never right after the start."""
    try:
        since = max(0.0, time.time() - os.path.getmtime(db.state_path))    # a clock set back must not postpone it for years
    except OSError:
        since = DAY
    return max(DAY - since, 300) + random.uniform(0, 4 * 3600)


def _worker(db):
    while True:
        time.sleep(_wait(db))
        if in_use(db):
            _check(db)


def start(asn: bool, city: bool):
    for db, enabled in ((ASN, asn), (CITY, city)):
        if enabled:
            threading.Thread(target=_worker, args=(db,), daemon=True, name=f"{db.name}-refresh").start()

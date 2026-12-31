import ipaddress
import os
import threading
import conf as _conf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GEOIP_PATH = os.path.join(_conf.DATA_DIR, "GeoLite2-City.mmdb")
GEOLITE_ASN_PATH = os.path.join(_conf.DATA_DIR, "GeoLite2-ASN.mmdb")
DBIP_PATH  = os.path.join(_conf.DATA_DIR, "dbip-asn.mmdb")
ASN_PATH   = GEOLITE_ASN_PATH
if not os.path.exists(ASN_PATH) and os.path.exists(DBIP_PATH):
    ASN_PATH = DBIP_PATH           # the free DB-IP database has the same fields; asn_refresh.py keeps it current

_reader     = None
_asn_reader = None
_isp_cache: dict = {}   # ip -> isp string
_geo_cache: dict = {}   # ip -> (lat, lon, country, isp)
_isp_lock = threading.Lock()
_city_lock = threading.Lock()
_asn_lock = threading.Lock()   # opening the ASN database / replacing it with a newer one


def _get_reader():
    global _reader
    if _reader is not None:
        return _reader
    with _city_lock:
        if _reader is not None:
            return _reader
        if not os.path.exists(GEOIP_PATH):
            return None
        try:
            import geoip2.database
            _reader = geoip2.database.Reader(GEOIP_PATH)
            return _reader
        except Exception as e:
            print(f"GeoIP reader init failed: {e}")
            return None


def _get_asn_reader():
    global _asn_reader
    if _asn_reader is not None:
        return _asn_reader
    with _asn_lock:
        if _asn_reader is not None:
            return _asn_reader
        if not os.path.exists(ASN_PATH):
            return None
        try:
            import geoip2.database
            _asn_reader = geoip2.database.Reader(ASN_PATH)
            return _asn_reader
        except Exception as e:
            print(f"GeoIP ASN reader init failed: {e}")
            return None


def use_dbip_asn(reader):
    """Lookups continue with the refreshed DB-IP database. The old reader is not closed: a lookup may be using it."""
    global _asn_reader, ASN_PATH
    with _asn_lock:
        ASN_PATH = DBIP_PATH
        _asn_reader = reader


def use_city(reader):
    """Lookups continue with the refreshed city database. The old reader is not closed: a lookup may be using it."""
    global _reader
    with _city_lock:
        _reader = reader


def dbip_used() -> bool:
    """Is any database in use from DB-IP, also under a GeoLite2 file name? Its licence requires the attribution in the UI."""
    for reader in (_get_reader(), _get_asn_reader()):
        try:
            if reader is not None and reader.metadata().database_type.startswith("DBIP"):
                return True
        except Exception:
            pass
    return False


def lookup_asn(ip: str) -> str | None:
    """Return ISP/org from ASN database, or None if unavailable."""
    asn = _get_asn_reader()
    if asn is None:
        return None
    try:
        r = asn.asn(ip)
        return r.autonomous_system_organization or None
    except Exception:
        return None


STALE_DAYS = 60


def db_status() -> dict:
    """State of the two GeoLite2 files: ok / old (older than STALE_DAYS) / missing, with the age in days."""
    import time
    out = {}
    for name, path in (("city", GEOIP_PATH), ("asn", ASN_PATH)):
        try:
            age = int((time.time() - os.path.getmtime(path)) // 86400)
        except OSError:
            out[name] = {"state": "missing", "age_days": None}
            continue
        out[name] = {"state": "old" if age > STALE_DAYS else "ok", "age_days": age}
    return out


def lookup_asn_number(ip: str) -> int | None:
    """Autonomous system number from the ASN database, or None."""
    asn = _get_asn_reader()
    if asn is None:
        return None
    try:
        return asn.asn(ip).autonomous_system_number or None
    except Exception:
        return None


def lookup_country_code(ip: str) -> str | None:
    """Two-letter ISO country code from the city database, or None."""
    reader = _get_reader()
    if reader is None:
        return None
    try:
        return reader.city(ip).country.iso_code or None
    except Exception:
        return None


def lookup(ip):
    """Return (lat, lon, country, isp). Safe for private/invalid IPs."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return 0.0, 0.0, "LAN", "Local"
    except ValueError:
        return 0.0, 0.0, "Invalid", "Invalid"

    lat, lon, country, isp = 0.0, 0.0, "Unknown", None

    reader = _get_reader()
    if reader is not None:
        try:
            res = reader.city(ip)
            lat = float(res.location.latitude or 0.0)
            lon = float(res.location.longitude or 0.0)
            country = res.country.name or "Unknown"
            isp = (getattr(res.traits, "isp", None)
                   or getattr(res.traits, "organization", None)
                   or lookup_asn(ip))
        except Exception:
            pass

    # Local databases only (GeoLite2-City + GeoLite2-ASN). Previously, when location
    # or ISP was missing, ip-api.com was queried — so IPs of attackers and of logged-in users
    # went to a third party.
    if not isp:
        isp = lookup_asn(ip)
    return lat, lon, country, isp or "Unknown"

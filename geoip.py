import ipaddress
import os
import threading
import conf as _conf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
GEOIP_PATH = os.path.join(_conf.DATA_DIR, "GeoLite2-City.mmdb")
ASN_PATH   = os.path.join(_conf.DATA_DIR, "GeoLite2-ASN.mmdb")

_reader     = None
_asn_reader = None
_isp_cache: dict = {}   # ip -> isp string
_geo_cache: dict = {}   # ip -> (lat, lon, country, isp)
_isp_lock = threading.Lock()


def _get_reader():
    global _reader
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
    if not os.path.exists(ASN_PATH):
        return None
    try:
        import geoip2.database
        _asn_reader = geoip2.database.Reader(ASN_PATH)
        return _asn_reader
    except Exception as e:
        print(f"GeoIP ASN reader init failed: {e}")
        return None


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

    # Jen lokalni databaze (GeoLite2-City + GeoLite2-ASN). Driv se pri chybejici
    # poloze nebo ISP ptal ip-api.com — IP utocniku i prihlasenych uzivatelu
    # tak odchazely tretí strane.
    if not isp:
        isp = lookup_asn(ip)
    return lat, lon, country, isp or "Unknown"

"""Monthly refresh of the DB-IP databases: when it asks, what it accepts, and that a failure changes nothing. No network."""
import dataclasses
import gzip
import io
import os
import re
import sys
import types
import urllib.error
from datetime import datetime, timezone

import pytest

import asn_refresh
import conf
import geoip
from routes import public

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEC = datetime(2026, 12, 27, tzinfo=timezone.utc)
JAN = datetime(2027, 1, 3, tzinfo=timezone.utc)


class _Reader:
    """Stands for geoip2: the test database is the text 'type|YYYY-MM|as number'."""
    def __init__(self, path):
        with open(path) as f:
            self.kind, month, number = f.read().rstrip("#").split("|")
        self.epoch = datetime.strptime(month, "%Y-%m").replace(tzinfo=timezone.utc).timestamp()
        self.number = int(number)
        self.closed = False

    def metadata(self):
        return types.SimpleNamespace(database_type=self.kind, build_epoch=self.epoch)

    def asn(self, ip):
        return types.SimpleNamespace(autonomous_system_number=self.number, autonomous_system_organization=f"AS{self.number}")

    def city(self, ip):
        return types.SimpleNamespace(country=types.SimpleNamespace(iso_code="CZ" if self.number else None))

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _db(month, number=64496, kind="DBIP-ASN-Lite (compat=GeoLite2-ASN)"):
    return f"{kind}|{month}|{number}".encode()


@pytest.fixture
def site(tmp_path, monkeypatch):
    """The December database in use and a server (dict month -> body or exception); asked = months requested."""
    database = types.ModuleType("geoip2.database")
    database.Reader = _Reader
    package = types.ModuleType("geoip2")
    package.database = database
    monkeypatch.setitem(sys.modules, "geoip2", package)
    monkeypatch.setitem(sys.modules, "geoip2.database", database)
    path = tmp_path / "dbip-asn.mmdb"
    path.write_bytes(_db("2026-12"))
    monkeypatch.setattr(geoip, "DBIP_PATH", str(path))
    monkeypatch.setattr(geoip, "GEOLITE_ASN_PATH", str(tmp_path / "GeoLite2-ASN.mmdb"))
    monkeypatch.setattr(geoip, "ASN_PATH", str(path))
    monkeypatch.setattr(geoip, "_asn_reader", None)
    monkeypatch.setattr(geoip, "GEOIP_PATH", str(tmp_path / "GeoLite2-City.mmdb"))
    monkeypatch.setattr(geoip, "_reader", None)
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(asn_refresh, "_failing", set())
    s = types.SimpleNamespace(path=path, dir=tmp_path, published={}, asked=[])

    def open_url(url):
        assert url.startswith("https://")
        month = url.split("lite-")[1][:7]
        s.asked.append(month)
        body = s.published.get(month)
        if body is None:
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body)
    monkeypatch.setattr(asn_refresh, "_open_url", open_url)
    return s


def test_nothing_is_asked_while_the_month_is_current(site):
    assert asn_refresh.refresh(asn_refresh.ASN, DEC) is None
    assert site.asked == []


def test_a_new_month_is_installed_and_used_without_a_restart(site):
    assert geoip.lookup_asn_number("192.0.2.1") == 64496
    old = geoip._asn_reader
    site.published["2027-01"] = gzip.compress(_db("2027-01", 64500))
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) == "2027-01"
    assert geoip.lookup_asn_number("192.0.2.1") == 64500
    assert not old.closed                                   # a lookup may still be using it
    assert site.path.read_bytes() == _db("2027-01", 64500)
    assert sorted(os.listdir(site.dir)) == ["dbip-asn.mmdb", "dbip-asn.state"]
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) is None and site.asked == ["2027-01"]


def test_a_month_that_is_not_out_yet_is_not_a_failure(site):
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) is None
    assert site.asked == ["2027-01"]


def test_the_previous_month_is_taken_when_the_new_one_is_late(site):
    site.path.write_bytes(_db("2026-10"))
    site.published["2026-12"] = gzip.compress(_db("2026-12", 64500))
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) == "2026-12"
    assert site.asked == ["2027-01", "2026-12"]


def test_a_database_built_before_its_month_is_not_downloaded_again(site):
    site.published["2027-01"] = gzip.compress(_db("2026-12", 64500))
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) == "2027-01"
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) is None and site.asked == ["2027-01"]


def test_an_unreadable_database_is_replaced(site):
    site.path.write_bytes(b"garbage")
    site.published["2026-12"] = gzip.compress(_db("2026-12"))
    assert asn_refresh.refresh(asn_refresh.ASN, DEC) == "2026-12"


@pytest.mark.parametrize("body", [
    OSError("no route to host"),
    b"<html>not a database</html>",
    gzip.compress(_db("2027-01"))[:-6],                                        # cut off
    gzip.compress(b"not a database"),
    gzip.compress(_db("2027-01", kind="DBIP-City-Lite")),
    gzip.compress(_db("2027-01", number=0)),                                   # the known address is not in it
    gzip.compress(_db("2027-01") + b"#" * 5000),                               # over the limit
], ids=["offline", "html", "cut", "garbage", "other-type", "empty", "too-big"])
def test_any_failure_keeps_the_old_database(site, monkeypatch, body):
    monkeypatch.setattr(asn_refresh, "ASN", dataclasses.replace(asn_refresh.ASN, max_bytes=4096))
    monkeypatch.setattr(asn_refresh, "CHUNK", 1024)
    assert geoip.lookup_asn_number("192.0.2.1") == 64496
    site.published["2027-01"] = body
    with pytest.raises(Exception):
        asn_refresh.refresh(asn_refresh.ASN, JAN)
    assert site.path.read_bytes() == _db("2026-12")
    assert geoip.lookup_asn_number("192.0.2.1") == 64496
    assert sorted(os.listdir(site.dir)) == ["dbip-asn.mmdb", "dbip-asn.state"]
    assert asn_refresh._wait(asn_refresh.ASN) > asn_refresh.DAY - 60                          # a failed check counts as today's


def test_a_series_of_failures_is_one_log_line(site, monkeypatch, capsys):
    results = [OSError("no route"), OSError("no route"), "2027-01", OSError("no route")]

    def refresh(db):
        r = results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(asn_refresh, "refresh", refresh)
    asn_refresh._check(asn_refresh.ASN)
    asn_refresh._check(asn_refresh.ASN)
    assert capsys.readouterr().out.count("\n") == 1
    asn_refresh._check(asn_refresh.ASN)
    asn_refresh._check(asn_refresh.ASN)
    assert capsys.readouterr().out.count("\n") == 2                            # installed; a new series


def test_only_a_dbip_database_in_use_is_refreshed(site):
    assert asn_refresh.in_use(asn_refresh.ASN)
    (site.dir / "GeoLite2-ASN.mmdb").write_bytes(b"x")
    assert not asn_refresh.in_use(asn_refresh.ASN)
    os.unlink(site.dir / "GeoLite2-ASN.mmdb")
    os.unlink(site.path)
    assert not asn_refresh.in_use(asn_refresh.ASN)


def test_a_check_is_never_right_after_the_start_and_at_most_daily(site):
    assert 300 <= asn_refresh._wait(asn_refresh.ASN) <= 300 + 4 * 3600                        # never checked yet
    asn_refresh._write_state(asn_refresh.ASN, "2026-12")
    assert asn_refresh._wait(asn_refresh.ASN) >= asn_refresh.DAY - 60
    os.utime(asn_refresh.ASN.state_path, (4e9, 4e9))                               # the clock was wrong
    assert asn_refresh._wait(asn_refresh.ASN) <= asn_refresh.DAY + 4 * 3600


def test_the_switch(monkeypatch):
    started = []
    monkeypatch.setattr(asn_refresh.threading, "Thread", lambda **k: started.append(k) or types.SimpleNamespace(start=lambda: None))
    asn_refresh.start(False, False)
    assert started == []
    asn_refresh.start(True, False)
    assert [k["args"] for k in started] == [(asn_refresh.ASN,)] and started[0]["daemon"]
    asn_refresh.start(False, True)
    assert started[1]["args"] == (asn_refresh.CITY,)
    assert conf.GEOIP_ASN_REFRESH is True and conf.GEOIP_CITY_REFRESH is True


def test_the_request_verifies_the_server_and_says_nothing_about_the_installation(monkeypatch):
    seen = {}

    class Opener:
        def open(self, req, timeout):
            seen.update(req=req, timeout=timeout)

    def build_opener(*handlers):
        seen["handlers"] = handlers
        return Opener()
    monkeypatch.setattr(asn_refresh.urllib.request, "build_opener", build_opener)
    asn_refresh._open_url(asn_refresh.URL.format(name="asn", month="2026-12"))
    ctx = seen["handlers"][0]._context
    assert ctx.check_hostname and ctx.verify_mode.name == "CERT_REQUIRED"
    assert seen["req"].header_items() == [("User-agent", "sentinel-alert")] and seen["timeout"]


def test_a_redirect_out_of_https_is_refused():
    h = asn_refresh._HttpsOnly()
    req = asn_refresh.urllib.request.Request("https://example.org/a")
    with pytest.raises(urllib.error.URLError):
        h.redirect_request(req, None, 302, "Found", {}, "http://example.org/b")
    assert h.redirect_request(req, None, 302, "Found", {}, "https://example.org/b").full_url == "https://example.org/b"


def test_the_attribution_is_shown_when_a_dbip_database_is_used(site, monkeypatch):
    monkeypatch.setattr(geoip, "_get_reader", lambda: None)
    assert geoip.dbip_used()
    monkeypatch.setattr(public, "_is_authed", lambda r: True)
    assert public.system_status(None)["geoip"]["dbip"] is True
    monkeypatch.setattr(geoip, "_asn_reader", types.SimpleNamespace(
        metadata=lambda: types.SimpleNamespace(database_type="GeoLite2-ASN")))
    assert not geoip.dbip_used()
    with open(os.path.join(ROOT, "static", "js", "03-core.js"), encoding="utf-8") as f:
        js = f.read()
    assert "g.dbip ?" in js and 'href="https://db-ip.com"' in js and "IP Geolocation by DB-IP" in js


def _city(month, number=1, kind="DBIP-City-Lite"):
    return _db(month, number, kind)


def test_the_city_database_from_dbip_is_refreshed_under_its_name(site, monkeypatch):
    city, urls = site.dir / "GeoLite2-City.mmdb", []
    city.write_bytes(_city("2026-12"))
    assert asn_refresh.in_use(asn_refresh.CITY)
    old = geoip._get_reader()
    site.published["2027-01"] = gzip.compress(_city("2027-01"))
    fetch = asn_refresh._open_url
    monkeypatch.setattr(asn_refresh, "_open_url", lambda url: urls.append(url) or fetch(url))
    monkeypatch.setattr(asn_refresh, "SYNC_EVERY", 4)
    monkeypatch.setattr(asn_refresh, "CHUNK", 8)
    assert asn_refresh.refresh(asn_refresh.CITY, JAN) == "2027-01"
    assert urls == ["https://download.db-ip.com/free/dbip-city-lite-2027-01.mmdb.gz"]
    assert city.read_bytes() == _city("2027-01")
    assert geoip._get_reader() is not old and not old.closed
    assert site.path.read_bytes() == _db("2026-12"), "the other database is not touched"
    assert sorted(os.listdir(site.dir)) == ["GeoLite2-City.mmdb", "dbip-asn.mmdb", "dbip-city.state"]


@pytest.mark.parametrize("content", [_city("2020-01", kind="GeoLite2-City"), b"garbage", None], ids=["maxmind", "unreadable", "missing"])
def test_a_city_database_from_elsewhere_is_left_alone(site, content):
    if content:
        (site.dir / "GeoLite2-City.mmdb").write_bytes(content)
    assert not asn_refresh.in_use(asn_refresh.CITY)


@pytest.mark.parametrize("body", [_db("2027-01"), _city("2027-01", number=0)], ids=["providers", "empty"])
def test_a_wrong_city_database_is_refused(site, body):
    city = site.dir / "GeoLite2-City.mmdb"
    city.write_bytes(_city("2026-12"))
    site.published["2027-01"] = gzip.compress(body)
    with pytest.raises(ValueError):
        asn_refresh.refresh(asn_refresh.CITY, JAN)
    assert city.read_bytes() == _city("2026-12") and not (site.dir / "GeoLite2-City.mmdb.part").exists()


@pytest.mark.parametrize("kind", ["GeoLite2-City", "DBIP-City (compat=City)"])
def test_a_database_installed_during_the_download_stays(site, monkeypatch, kind):
    city = site.dir / "GeoLite2-City.mmdb"
    city.write_bytes(_city("2026-12"))
    site.published["2027-01"] = gzip.compress(_city("2027-01"))
    fetch, other = asn_refresh._open_url, _city("2026-11", kind=kind)
    monkeypatch.setattr(asn_refresh, "_open_url", lambda url: city.write_bytes(other) and fetch(url))
    assert asn_refresh.refresh(asn_refresh.CITY, JAN) is None
    assert city.read_bytes() == other and geoip._reader is None and not (site.dir / "GeoLite2-City.mmdb.part").exists()


def test_an_unusable_file_is_not_downloaded_every_day_but_a_cut_one_is(site):
    site.published["2027-01"] = gzip.compress(_db("2027-01"))[:-6]
    for _ in range(2):
        with pytest.raises(EOFError):
            asn_refresh.refresh(asn_refresh.ASN, JAN)
    site.published["2027-01"] = gzip.compress(_db("2027-01", number=0))
    with pytest.raises(ValueError):
        asn_refresh.refresh(asn_refresh.ASN, JAN)
    assert asn_refresh.refresh(asn_refresh.ASN, JAN) is None and len(site.asked) == 3


def test_a_nearly_full_disk_downloads_nothing(site, monkeypatch):
    monkeypatch.setattr(asn_refresh.shutil, "disk_usage", lambda p: types.SimpleNamespace(free=10))
    with pytest.raises(ValueError, match="disk space"):
        asn_refresh.refresh(asn_refresh.ASN, JAN)
    assert site.asked == []


def test_the_attribution_is_under_the_globe():
    with open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8") as f:
        html = f.read()
    assert re.search(r'id="globe-credit" hidden><a href="https://db-ip.com"[^>]*>IP Geolocation by DB-IP</a>', html)
    with open(os.path.join(ROOT, "static", "js", "03-core.js"), encoding="utf-8") as f:
        assert "$('globe-credit').hidden = !cfg.geo_dbip" in f.read()

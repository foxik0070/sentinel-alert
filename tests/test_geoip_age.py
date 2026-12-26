"""Age of the GeoLite2 databases: shown in the status and reported to Sentinel when missing or too old."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import bridge
import geoip


def _files(monkeypatch, tmp_path, city_days=None, asn_days=None):
    for attr, name, days in (("GEOIP_PATH", "city.mmdb", city_days), ("ASN_PATH", "asn.mmdb", asn_days)):
        p = tmp_path / name
        if days is not None:
            p.write_bytes(b"x")
            t = time.time() - days * 86400
            os.utime(p, (t, t))
        monkeypatch.setattr(geoip, attr, str(p))


def test_status_has_state_and_age(monkeypatch, tmp_path):
    _files(monkeypatch, tmp_path, city_days=10, asn_days=100)
    s = geoip.db_status()
    assert s["city"]["state"] == "ok" and s["city"]["age_days"] == 10
    assert s["asn"]["state"] == "old" and s["asn"]["age_days"] == 100


def test_missing_databases(monkeypatch, tmp_path):
    _files(monkeypatch, tmp_path)
    s = geoip.db_status()
    assert s["city"] == {"state": "missing", "age_days": None}


def test_event_is_ok_when_fresh(monkeypatch, tmp_path):
    _files(monkeypatch, tmp_path, city_days=5, asn_days=5)
    ev = bridge.geoip_event()
    assert (ev["plugin"], ev["check_name"], ev["status"]) == ("sentinel_alert_geoip_db", "geoip_db", "ok")


def test_event_is_active_for_old_or_missing_city_with_a_stable_message(monkeypatch, tmp_path):
    _files(monkeypatch, tmp_path, city_days=70)
    a = bridge.geoip_event()
    _files(monkeypatch, tmp_path, city_days=71)
    b = bridge.geoip_event()
    assert a["status"] == "active" and a["message"] == b["message"]        # the age is in details, so the delta filter stays quiet
    _files(monkeypatch, tmp_path)
    assert bridge.geoip_event()["status"] == "active"


def test_a_missing_asn_database_is_optional(monkeypatch, tmp_path):
    _files(monkeypatch, tmp_path, city_days=5)
    assert bridge.geoip_event()["status"] == "ok"


def test_the_finding_has_its_own_plugin_so_the_heartbeat_cannot_close_it(monkeypatch, tmp_path):
    # Sentinel keys a finding by the plugin field only; the heartbeat (status ok, every minute) uses "sentinel_alert".
    _files(monkeypatch, tmp_path)
    assert bridge.geoip_event()["plugin"] not in ("sentinel_alert", "")

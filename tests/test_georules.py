"""Country and ASN rules for automatic blocking: a listed country or ASN is blocked on the first hit, an allow list wins."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import georules


def test_parse_accepts_codes_and_asn_in_any_case():
    cs, asns = georules.parse("cn, RU ,xx1,  ,AS64496, 64497, as-bad, 99999999999")
    assert cs == {"CN", "RU"}                               # "xx1" is not a two-letter code
    assert asns == {64496, 64497}


def test_a_listed_country_or_asn_matches(monkeypatch):
    monkeypatch.setattr(georules, "_where", lambda ip: ("CN", 64500))
    r = georules.Rules(block_countries="CN", block_asns="", allow_countries="", allow_asns="")
    assert r.match("203.0.113.5") == "country CN"
    r = georules.Rules(block_countries="", block_asns="AS64500", allow_countries="", allow_asns="")
    assert r.match("203.0.113.5") == "asn 64500"


def test_allow_lists_win_over_block_lists(monkeypatch):
    monkeypatch.setattr(georules, "_where", lambda ip: ("CN", 64500))
    assert georules.Rules("CN", "", "CN", "").match("203.0.113.5") is None
    assert georules.Rules("", "64500", "", "64500").match("203.0.113.5") is None
    assert georules.Rules("CN", "", "", "64500").match("203.0.113.5") is None        # allowed by its ASN although the country is blocked


def test_unknown_location_and_empty_rules_never_match(monkeypatch):
    monkeypatch.setattr(georules, "_where", lambda ip: (None, None))
    assert georules.Rules("CN", "64500", "", "").match("203.0.113.5") is None
    monkeypatch.setattr(georules, "_where", lambda ip: ("CN", 64500))
    assert georules.Rules("", "", "", "").match("203.0.113.5") is None


def test_the_enabled_flag_is_false_without_block_rules():
    assert not georules.Rules("", "", "CN", "64500").enabled
    assert georules.Rules("CN", "", "", "").enabled


def test_runtime_rebuilds_the_rules_when_the_settings_change(monkeypatch):
    import conf
    import runtime
    monkeypatch.setattr(georules, "_where", lambda ip: ("CN", 64500))
    monkeypatch.setattr(conf, "MIKROTIK_GEO_BLOCK_COUNTRIES", "")
    assert runtime._geo_reason("203.0.113.5") is None
    monkeypatch.setattr(conf, "MIKROTIK_GEO_BLOCK_COUNTRIES", "CN")
    assert runtime._geo_reason("203.0.113.5") == "country CN"
    monkeypatch.setattr(conf, "MIKROTIK_GEO_ALLOW_ASNS", "64500")
    assert runtime._geo_reason("203.0.113.5") is None

"""Server-generated texts (notifications, live log, report) in Czech and English."""
import re
import string

import pytest

import alerts
import conf
import texts

CZECH = re.compile(r"[ěščřžýáíéůúňťďĚŠČŘŽÝÁÍÉŮÚŇŤĎ]")


def _fields(s):
    return {f for _, f, _, _ in string.Formatter().parse(s) if f}


def test_every_text_has_both_languages_with_same_placeholders():
    for key, variants in texts.TEXTS.items():
        assert set(variants) == {"cs", "en"}, key
        assert _fields(variants["cs"]) == _fields(variants["en"]), key
        assert not CZECH.search(variants["en"]), key


def test_t_follows_configured_language(monkeypatch):
    monkeypatch.setattr(conf, "LANGUAGE", "en")
    assert texts.t("offline_body", name="nas", ip="10.0.0.5") == "nas (10.0.0.5) stopped responding"
    monkeypatch.setattr(conf, "LANGUAGE", "cs")
    assert texts.t("offline_body", name="nas", ip="10.0.0.5") == "nas (10.0.0.5) přestalo odpovídat"
    # explicit language wins, unknown falls back to the configured one
    assert texts.t("spike_title", "en") == "ATTACK SPIKE"
    assert texts.t("spike_title", "de") == "ŠPIČKA ÚTOKŮ"


def test_log_event_carries_english_msg_and_both_variants():
    ev = texts.log_event("selftest_ok", n=3)
    assert ev["msg"] == "SELF-TEST: all 3 hosts OK"
    assert ev["msg_i18n"]["cs"] == "SELF-TEST: všech 3 hostů OK"


@pytest.fixture
def report_db(monkeypatch, tmp_path):
    import app as _app
    import db_init
    db_path = str(tmp_path / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db_path)
    monkeypatch.setattr(db_init, "DB_PATH", db_path)
    db_init.init()
    return _app


def test_report_in_requested_language(report_db):
    en = report_db._generate_report_html("en")
    cs = report_db._generate_report_html("cs")
    assert 'lang="en"' in en and "DAILY REPORT" in en and not CZECH.search(en)
    assert 'lang="cs"' in cs and "DENNÍ REPORT" in cs


def test_ntfy_title_keeps_diacritics():
    assert alerts._header_text("ATTACK SPIKE") == "ATTACK SPIKE"
    enc = alerts._header_text("ŠPIČKA ÚTOKŮ")
    assert enc.startswith("=?UTF-8?B?") and enc.isascii()

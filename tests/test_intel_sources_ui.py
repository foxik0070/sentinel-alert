"""The settings status pane lists the data sources (threat-intel feeds, GeoLite2 files) with their age: translated, escaped."""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*p):
    return open(os.path.join(_ROOT, *p), encoding="utf-8").read()


KEYS = ("core_st_intel_title", "core_st_intel_off", "core_st_intel_never", "core_st_intel_missing",
        "core_st_intel_ok", "core_st_intel_err", "core_st_geoip_age")


def test_texts_exist_in_both_languages():
    core = _read("static", "js", "i18n", "core.js")
    for key in KEYS:
        assert core.count(key + ":") == 2, key


def test_block_is_wired_to_the_api_and_escapes_outside_text():
    js = _read("static", "js", "03-core.js")
    assert "/api/threatintel/status" in js and "_intelSourcesBlock(intel, g.age)" in js
    blk = js.split("function _intelSourcesBlock")[1].split("async function openSettings")[0]
    assert "_escHtml(name)" in blk and "_escHtml(text)" in blk          # feed names and error texts come from outside
    assert "onclick" not in blk

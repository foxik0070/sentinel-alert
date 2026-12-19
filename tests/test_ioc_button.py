"""The settings window has a download button for the IOC export, wired to the API and translated."""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*p):
    return open(os.path.join(_ROOT, *p), encoding="utf-8").read()


def test_button_is_wired_to_the_csv_export():
    assert 'id="cfg-ioc"' in _read("static", "index.html")
    assert "/api/ioc?format=csv" in _read("static", "js", "03-core.js")


def test_texts_exist_in_both_languages():
    core = _read("static", "js", "i18n", "core.js")
    assert core.count("core_ioc_csv:") == 2 and core.count("core_ioc_csv_title:") == 2

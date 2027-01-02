"""What the page offers: the playbook form, age of data, charts and globe for screen readers and keyboard, phone."""
from pathlib import Path

STATIC = Path(__file__).resolve().parent.parent / "static"


def _read(name):
    return (STATIC / name).read_text(encoding="utf-8")


def test_the_playbook_form_offers_everything_a_rule_can_have():
    import playbooks
    js = _read("js/11-ux.js")
    for key in ("known_bad", "watchlist", "min_hits", "country"):
        assert f"pbf-{key}" in js
    for action in playbooks.ACTIONS:
        assert f'class="pbf-act" value="{action}"' in js


def test_the_age_of_data_and_a_lost_connection_are_shown():
    assert 'id="data-age"' in _read("index.html")
    core = _read("js/03-core.js")
    assert "core_data_lost_age" in core and "setInterval(_showDataAge" in core


def test_charts_and_the_globe_have_a_text_alternative_and_keys():
    assert "setAttribute('aria-label'" in _read("js/11-ux.js")
    assert 'id="globe-viz" tabindex="0"' in _read("index.html")
    assert "ArrowLeft" in _read("js/01-globe.js")


def test_the_detail_of_an_address_fills_a_phone():
    assert "#ipintel-modal .modal-box { width: 100vw" in _read("style.css")
    js = _read("js/11-ux.js")
    for button in ("ipm-watch-btn", "ipm-block-btn", "ipm-never-btn", "ipm-copy-btn"):
        assert button in js

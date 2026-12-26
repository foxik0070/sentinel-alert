"""The settings window has a panel for the blocklist recipients: wired to the API, translated, no inline handlers."""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*p):
    return open(os.path.join(_ROOT, *p), encoding="utf-8").read()


def test_panel_is_in_the_system_tab_and_calls_the_api():
    core = _read("static", "js", "03-core.js")
    assert "_cfgSecurityBlock() + _cfgWatchlistBlock() + _cfgFeedBlock()" in core
    assert "/api/feed/tokens" in core and "method: 'POST'" in core and "method: 'DELETE'" in core
    assert "uiConfirm(tr('core_feed_confirm'))" in core        # no native confirm()


def test_actions_are_whitelisted():
    actions = _read("static", "js", "00-actions.js")
    assert "'_cfgFeedAdd'" in actions and "'_cfgFeedRevoke'" in actions
    assert "onclick" not in _read("static", "js", "03-core.js").split("function _cfgFeedBlock")[1].split("function _cfgField")[0]


def test_texts_exist_in_both_languages():
    core = _read("static", "js", "i18n", "core.js")
    for key in ("core_feed_title", "core_feed_add", "core_feed_revoke", "core_feed_new", "core_feed_off", "core_feed_confirm",
                "core_feed_router", "core_feed_router_off"):
        assert core.count(key + ":") == 2, key

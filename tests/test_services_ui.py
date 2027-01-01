"""The Services overview: what does not work comes first and says why; nothing is told by a colour alone."""
import pathlib
import re

STATIC = pathlib.Path(__file__).resolve().parent.parent / "static"
JS = (STATIC / "js" / "08-services.js").read_text(encoding="utf-8")
I18N = (STATIC / "js" / "i18n" / "services.js").read_text(encoding="utf-8")
HTML = (STATIC / "index.html").read_text(encoding="utf-8")


def _function(name):
    return JS[JS.index(f"function {name}("):].split("\n}\n", 1)[0]


def test_every_plural_form_is_translated():
    keys = set(re.findall(r"_svcCount\('(\w+)'", JS))
    assert keys == {"svc_n_down", "svc_n_flap", "svc_n_pending", "svc_n_up", "svc_n_paused", "svc_n_cert", "svc_outages"}
    for key in keys:
        for form in ("one", "few", "many"):
            assert len(re.findall(rf"^\s+{key}_{form}: ", I18N, re.M)) == 2, f"{key}_{form}"


def test_failing_services_come_first():
    assert "_SVC_ORDER = { down: 0, flap: 1, pending: 2, up: 3, paused: 4 }" in JS
    render = _function("svcRender")
    assert render.index("svc_h_attention") < render.index("svc_h_pending") < render.index("svc_h_ok") < render.index("svc_h_paused")


def test_a_state_has_a_word_and_a_sign():
    text = _function("_svcStateText")
    for sign, key in (("●", "svc_state_up"), ("✖", "svc_state_down"), ("⚠", "svc_state_flap"), ("—", "svc_pending"), ("‖", "svc_state_paused")):
        assert f"'{sign} ' + tr('{key}')" in text


def test_names_targets_and_reasons_are_escaped():
    for name in ("_svcTile", "_svcTroubleTile"):
        body = _function(name)
        for value in ("svc.name", "tgt") + (("why",) if name == "_svcTroubleTile" else ()):
            assert f"${{_esc({value})}}" in body and f"${{{value}}}" not in body, (name, value)


def test_every_action_is_still_offered():
    parts = _function("_svcTileParts")
    for action in ("svcShowDetail", "svcCheckOne", "svcDelete"):
        assert f"'{action}'" in parts
    for control in ("svc-check-btn", "svc-add-btn", "svc-interval", "svc-view-tiles", "svc-view-table", "svc-stats-row", "svc-status"):
        assert f'id="{control}"' in HTML
    tabs = re.findall(r'class="tab-btn[^"]*" data-tab="(\w+)"', HTML)
    assert tabs == ["threat", "network", "services", "proxy", "pihole"]


def test_a_paused_service_is_not_counted_and_cannot_be_checked():
    assert "if (s.enabled === false) return 'paused';" in _function("_svcState")
    assert "_svcData.length - cnt.paused" in _function("svcRender")
    for name, cond in (("_svcTileParts", "svc.enabled === false"), ("_svcRow", "cls === 'paused'"), ("svcShowDetail", "st === 'paused'")):
        assert re.search(re.escape(cond) + r" \? '' : `<button", _function(name)), name


def test_the_full_name_is_told_on_hover():
    for name in ("_svcTile", "_svcTroubleTile", "_svcRow"):
        assert 'title="${_esc(svc.name)}"' in _function(name), name

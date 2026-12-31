"""The page runs under a Content-Security-Policy without 'unsafe-inline' for script: no inline handlers,
every control names an action that is on the allow-list and really exists."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "static"
SOURCES = [STATIC / "index.html"] + sorted((STATIC / "js").glob("*.js"))
SOURCES_NO_DISPATCHER = [p for p in SOURCES if p.name != "00-actions.js"]


def _text(p):
    return p.read_text(encoding="utf-8")


def _used():
    names = set()
    for p in SOURCES_NO_DISPATCHER:
        t = _text(p)
        names |= {m.group(2) for m in re.finditer(r'data-(click|change|input|enter)="(\w+)"', t)}
        names |= {m.group(2) for m in re.finditer(r"_da\(\s*'(click|change|input|enter)'\s*,\s*'(\w+)'", t)}
    return names


def _allowed():
    t = _text(STATIC / "js" / "00-actions.js")
    block = t.split("_ALLOWED_ACTIONS = new Set([")[1].split("]);")[0]
    return set(re.findall(r"'(\w+)'", block))


def test_no_inline_event_handler_attributes_remain():
    pat = re.compile(r"""[\s"'`]on(click|change|input|submit|load|error|mouse\w+|key\w+|focus|blur|dblclick|drag\w*|drop|toggle)\s*=""")
    for p in SOURCES_NO_DISPATCHER:
        for n, line in enumerate(_text(p).splitlines(), 1):
            if pat.search(line) and not line.lstrip().startswith(("//", "*", "<!--")):
                raise AssertionError(f"{p.name}:{n}: inline handler: {line.strip()[:100]}")
    assert "javascript:" not in "".join(_text(p) for p in SOURCES_NO_DISPATCHER)


def test_every_used_action_is_allowed_and_defined():
    allowed, used = _allowed(), _used()
    assert used - allowed == set(), f"not on the allow-list: {sorted(used - allowed)}"
    builtin = {"hide", "hideStyle", "copy"}
    defined = set()
    for p in SOURCES_NO_DISPATCHER:
        defined |= set(re.findall(r"^(?:async\s+)?function\s+(\w+)\s*\(", _text(p), re.M))
    missing = {n for n in used if n not in builtin and n not in defined}
    assert missing == set(), f"used but no such function: {sorted(missing)}"


def test_allow_list_has_no_stale_entries():
    assert _allowed() - _used() == set()


def test_csp_header_has_no_unsafe_inline_for_script_and_no_foreign_origins():
    import app as _app
    from types import SimpleNamespace
    from starlette.datastructures import Headers
    csp = _app._csp_for(SimpleNamespace(headers=Headers({"host": "alert.example.org:5056"})))
    script = re.search(r"script-src ([^;]*)", csp).group(1)
    assert script == "'self'"
    for directive in ("connect-src", "img-src", "font-src"):
        val = re.search(directive + r" ([^;]*)", csp).group(1)
        assert "https:" not in val and "http:" not in val and "*" not in val, (directive, val)
    assert "ws://alert.example.org:5056" in csp and "wss://alert.example.org:5056" in csp
    for must in ("object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'self'"):
        assert must in csp
    # a hostile Host header cannot add sources to the policy
    bad = _app._csp_for(SimpleNamespace(headers=Headers({"host": "x.test; script-src *"})))
    assert "script-src *" not in bad and "x.test" not in bad

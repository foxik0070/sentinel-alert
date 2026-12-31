"""UI translations: every key used in the UI exists in both languages, and the
Czech and English parts of each dictionary have the same keys."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent / "static"
KEY_LINE = re.compile(r"^\s+([a-z0-9_]+)\s*:\s*['\"`]", re.M)


def _dicts():
    out = {}
    for f in sorted((ROOT / "js" / "i18n").glob("*.js")):
        src = f.read_text(encoding="utf-8")
        cs_part, en_part = src.split("en: {", 1)
        out[f.name] = (set(KEY_LINE.findall(cs_part.split("cs: {", 1)[1])), set(KEY_LINE.findall(en_part)))
    return out


def test_same_keys_in_both_languages():
    for name, (cs, en) in _dicts().items():
        assert cs == en, f"{name}: only cs {sorted(cs - en)}, only en {sorted(en - cs)}"


def test_used_keys_exist():
    known = set().union(*(cs for cs, _ in _dicts().values()))
    used = set()
    for f in list((ROOT / "js").glob("*.js")) + [ROOT / "index.html"]:
        src = f.read_text(encoding="utf-8")
        used |= set(re.findall(r"\btr\(\s*['\"]([a-z0-9_]+)['\"]", src))
        used |= set(re.findall(r"data-i18n(?:-title|-placeholder|-html)?=\"([a-z0-9_]+)\"", src))
    missing = sorted(used - known)
    assert not missing, f"keys used but not defined: {missing}"


def test_no_duplicate_key_across_dictionaries():
    seen = {}
    for name, (cs, _) in _dicts().items():
        for k in cs:
            assert k not in seen, f"key {k} in {seen.get(k)} and {name}"
            seen[k] = name

"""Upgrade: a configuration written for an older version keeps working and the options added since are off by default."""
import json
import os
import subprocess
import sys

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OLD_CONF = """[server]
port = 5056

[mikrotik]
host = 192.0.2.1
auto_block_threshold = 3
auto_block_ignore = 198.51.100.0/24

[proxy]
server =
"""

NEW_OPTIONS_OFF = ["MIKROTIK_GEO_BLOCK_COUNTRIES", "MIKROTIK_GEO_BLOCK_ASNS", "MIKROTIK_GEO_ALLOW_COUNTRIES", "MIKROTIK_GEO_ALLOW_ASNS"]


def _load(tmp_path, text):
    p = tmp_path / "old.conf"
    p.write_text(text)
    names = [*NEW_OPTIONS_OFF, "MIKROTIK_HOST", "MIKROTIK_AUTO_BLOCK_IGNORE"]
    code = f"import json, conf; print(json.dumps({{k: getattr(conf, k) for k in {names!r}}}))"
    out = subprocess.run([sys.executable, "-c", code], cwd=APP, env={**os.environ, "SENTINEL_CONF": str(p)},
                         capture_output=True, text=True, timeout=60, check=True).stdout
    return json.loads(out.strip().splitlines()[-1])


def test_an_old_config_loads_and_new_options_are_off(tmp_path):
    v = _load(tmp_path, OLD_CONF)
    assert all(v[k] == "" for k in NEW_OPTIONS_OFF)
    assert v["MIKROTIK_HOST"] == "192.0.2.1" and v["MIKROTIK_AUTO_BLOCK_IGNORE"] == ["198.51.100.0/24"]


def test_a_missing_or_empty_config_loads(tmp_path):
    assert all(v == "" for k, v in _load(tmp_path, "").items() if k in NEW_OPTIONS_OFF)

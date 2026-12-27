"""An existing configuration that cannot be read must stop the service, not start it with the defaults."""
import os
import subprocess
import sys

_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _import_conf(path):
    env = dict(os.environ, SENTINEL_CONF=str(path))
    return subprocess.run([sys.executable, "-c", "import conf"], cwd=_APP, env=env, capture_output=True, text=True, timeout=60)


def test_unreadable_config_stops_with_a_message(tmp_path):
    r = _import_conf(tmp_path)                       # a directory: exists, but cannot be read as a file
    assert r.returncode != 0 and "cannot be read" in r.stderr


def test_missing_config_uses_the_defaults(tmp_path):
    assert _import_conf(tmp_path / "none.conf").returncode == 0

"""2FA and the API token are saved next to the data: the config file is read-only for the service user."""
import os
import stat

import pytest

import app_core
import conf


@pytest.fixture
def paths(tmp_path, monkeypatch):
    main = tmp_path / "alert.conf"
    main.write_text(f"[paths]\ndata_dir = {tmp_path}\n[auth]\napi_token = old\n[server]\nport = 5056\n")
    main.chmod(0o400)
    monkeypatch.setattr(conf, "CONF_PATH", str(main))
    monkeypatch.setattr(conf, "UI_SETTINGS_PATH", str(tmp_path / "ui-settings.conf"))
    return main


def test_saved_without_touching_the_config(paths):
    before = paths.read_text()
    app_core._set_conf_value("auth", "api_token", "")
    app_core._set_conf_value("auth", "totp_secret", "ABC")
    assert paths.read_text() == before
    assert stat.S_IMODE(os.stat(conf.UI_SETTINGS_PATH).st_mode) == 0o600
    with pytest.raises(ValueError):
        app_core._set_conf_value("server", "port", "1")


def test_saved_values_win_after_a_restart(tmp_path):
    """A fresh interpreter: reloading conf here would change it for the other tests."""
    import subprocess
    import sys
    main = tmp_path / "alert.conf"
    main.write_text(f"[paths]\ndata_dir = {tmp_path}\n[auth]\napi_token = old\n")
    (tmp_path / "ui-settings.conf").write_text("[auth]\napi_token =\ntotp_secret = ABC\npassword = no\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}
    env["SENTINEL_CONF"] = str(main)
    out = subprocess.run([sys.executable, "-c", "import conf; print(repr(conf.AUTH_API_TOKEN), conf.AUTH_TOTP_SECRET, conf.AUTH_PASSWORD)"],
                         env=env, cwd=os.path.dirname(os.path.abspath(conf.__file__)), capture_output=True, text=True)
    assert out.stdout.split() == ["''", "ABC", "admin"], out.stderr

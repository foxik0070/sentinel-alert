"""What the page sends, in a real browser over a local instance with invented data: a permanent block, the settings.
Skipped where Selenium or Chrome is not there."""
import configparser
import shutil
import socket
import threading
import time

import pytest

pytest.importorskip("selenium")
from selenium import webdriver  # noqa: E402
from selenium.webdriver.support.ui import WebDriverWait  # noqa: E402

import app as alert_app  # noqa: E402
import app_core  # noqa: E402
import conf  # noqa: E402

CHROME = shutil.which("google-chrome") or shutil.which("chromium")
pytestmark = pytest.mark.skipif(not CHROME, reason="no Chrome")

# keeps what the page sends and answers it, nothing reaches a router
CATCH = """
window.sent = [];
const real = window.fetch.bind(window);
window.fetch = (url, opts) => {
    if (opts && opts.method === 'POST') {
        window.sent.push([String(url), JSON.parse(opts.body || 'null')]);
        return Promise.resolve(new Response('{"ok": true}', {headers: {'Content-Type': 'application/json'}}));
    }
    return real(url, opts);
};
"""


@pytest.fixture
def page(tmp_path, monkeypatch):
    import uvicorn
    path = tmp_path / "sentinel-alert.conf"
    path.write_text("# kept\n[sentinel]\ntoken = invented~token\n[honeypot]\nenabled = false\n")
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(alert_app.app, host="127.0.0.1", port=port, log_level="error", ws="none"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    options = webdriver.ChromeOptions()
    options.binary_location = CHROME
    for arg in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--enable-unsafe-swiftshader"):
        options.add_argument(arg)
    try:
        driver = webdriver.Chrome(options=options)
    except Exception as e:                              # noqa: BLE001 - no driver on this machine
        server.should_exit = True
        pytest.skip(f"Chrome cannot be driven: {type(e).__name__}")
    base = f"http://127.0.0.1:{port}"
    driver.get(base)
    driver.add_cookie({"name": app_core._AUTH_COOKIE, "value": app_core._make_token("a")})
    driver.get(base)
    wait = WebDriverWait(driver, 20)
    wait.until(lambda d: d.execute_script("return typeof openSettings === 'function' && typeof mtBlockIP === 'function'"))
    driver.execute_script(CATCH)
    yield driver, wait, path
    driver.quit()
    server.should_exit = True
    thread.join(5)


def test_a_permanent_block_is_sent_as_one(page):
    driver, wait, _ = page
    driver.execute_script("""
        document.getElementById('mt-block-ip').value = '192.0.2.44';
        document.getElementById('mt-block-timeout').value = '';
        mtBlockIP();""")
    sent = wait.until(lambda d: d.execute_script("return window.sent.length && window.sent"))
    assert sent[0] == ["/api/mikrotik/block", {"ip": "192.0.2.44", "comment": "sentinel-manual", "timeout": ""}]


def test_settings_hide_secrets_and_send_only_what_changed(page):
    driver, wait, path = page
    driver.execute_script("openSettings()")
    wait.until(lambda d: d.execute_script("return document.querySelectorAll('#cfg-body input[data-section]').length"))
    assert "invented~token" not in driver.page_source
    values = driver.execute_script("return [...document.querySelectorAll('#cfg-body input')].map(i => i.value)")
    assert "invented~token" not in values
    fields = driver.execute_script("return [...document.querySelectorAll('#cfg-body input[data-section]')]"
                                   ".map(i => i.dataset.section + '.' + i.dataset.key)")
    assert len(fields) == len(set(fields)), "a setting is offered twice"
    driver.execute_script("document.getElementById('cfg-save').click()")
    sent = wait.until(lambda d: d.execute_script("return window.sent.length && window.sent"))
    assert sent == [["/api/config/update", {}]]
    assert configparser.ConfigParser().read(str(path)) and "# kept" in path.read_text()

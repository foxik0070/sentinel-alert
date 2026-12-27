"""A webhook (authorized with the read-only token) must not trigger a block on the firewall."""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The application code is split across app.py, the shared modules and routes/*.py.
_FILES = [os.path.join(_ROOT, f) for f in (
    "app.py", "app_core.py", "runtime.py", "service_checks.py")] + sorted(
    os.path.join(_ROOT, "routes", f) for f in os.listdir(os.path.join(_ROOT, "routes"))
    if f.endswith(".py"))


def _all_source() -> str:
    return "\n".join(open(f, encoding="utf-8").read() for f in _FILES)


def test_autoblock_skips_webhook():
    src = _all_source()
    i = src.index("if (conf.MIKROTIK_AUTO_BLOCK and conf.router_blocking()")
    assert 'ev.get("source") not in ("webhook", "demo")' in src[i:i + 400]
    j = src.index("if (conf.THREATINTEL_AUTOBLOCK and conf.router_blocking()")
    assert 'ev.get("source") not in ("webhook", "demo")' in src[j:j + 300]


def test_webhook_attack_is_marked():
    src = _all_source()
    i = src.index('@router.post("/api/webhook/{token}")')
    assert '"source": "webhook"' in src[i:i + 2500]

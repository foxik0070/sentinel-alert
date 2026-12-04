"""Webhook (autorizace read-only tokenem) nesmi spustit blokaci na firewallu."""
import os

_APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")


def test_autoblok_vynechava_webhook():
    src = open(_APP, encoding="utf-8").read()
    i = src.index("if (conf.MIKROTIK_AUTO_BLOCK and conf.MIKROTIK_HOST")
    assert 'ev.get("source") != "webhook"' in src[i:i + 400]
    j = src.index("if (conf.THREATINTEL_AUTOBLOCK and conf.MIKROTIK_HOST")
    assert 'ev.get("source") != "webhook"' in src[j:j + 300]


def test_webhook_utok_je_oznacen():
    src = open(_APP, encoding="utf-8").read()
    i = src.index('@app.post("/api/webhook/{token}")')
    assert '"source": "webhook"' in src[i:i + 2500]

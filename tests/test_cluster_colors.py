"""Barvy clusteru v seznamu prihlasenych uzivatelu.

Pozadavek: rozdelit uzivatele podle clusteru a odlisit je barvou. Paleta je
overena validatorem proti tmavemu podkladu #06121a (CVD ΔE 8.4, kontrast
vsech >= 3:1) — nesmi se menit od oka.
"""
import os
import re

import pytest

_JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'static', 'js', '02-devices.js')


@pytest.fixture(scope="module")
def js():
    return open(_JS, encoding='utf-8').read()


def test_poradi_z_configu(js, monkeypatch):
    """Poradi clusteru je nastaveni instance, ne konstanta v kodu."""
    assert re.search(r"let CLUSTER_ORDER = \[\];", js)
    import conf
    monkeypatch.setattr(conf, "MODE_CLUSTER_ORDER", ["alfa", "beta"])
    import app as _app
    from fastapi.testclient import TestClient
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("a"))
        assert k.get("/api/config").json()["cluster_order"] == ["alfa", "beta"]
    core = open(_JS.replace("02-devices.js", "03-core.js"), encoding="utf-8").read()
    assert "CLUSTER_ORDER = cfg.cluster_order" in core


def test_palette_is_the_validated_one(js):
    """Hodnoty proslé validatorem. Zmena = znovu spustit validator."""
    colors = re.search(r"CLUSTER_COLORS = \[(.*?)\]", js, re.S).group(1)
    for hexv in ('#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#9085e9'):
        assert hexv in colors, f"{hexv} chybi v palete"


def test_poradi_se_orizne_na_paletu():
    """Vic clusteru nez barev: navic dostanou "ostatni", necykli se."""
    core = open(_JS.replace("02-devices.js", "03-core.js"), encoding="utf-8").read()
    assert "cfg.cluster_order.slice(0, CLUSTER_COLORS.length)" in core


def test_colors_are_not_cycled(js):
    """9. cluster nesmi dostat barvu nekoho jineho — spadne do 'ostatni'."""
    assert 'CLUSTER_OTHER' in js
    assert '% CLUSTER_COLORS.length' not in js, "modulo = cyklovani barev"


def test_cluster_name_is_always_shown(js):
    """Identita nesmi byt jen barvou (barvoslepi, tisk)."""
    assert 'key.toUpperCase()' in js, "nazev clusteru se musi vypsat vedle barvy"


def test_globe_colors_by_cluster(js):
    assert 'clusterColor(u.cluster)' in js, "oblouky na globusu maji barvu clusteru"

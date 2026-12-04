"""U utocnika je videt, ze uz je zablokovany — a jestli utoci i po blokaci.

Adresa muze byt na seznamu blocked_ips, a pritom utocit dal, kdyz pravidlo
na routeru seznam nepouziva pro provoz, ktery k honeypotu dorazi. UI to
dosud nemelo jak ukazat a u adresy porad nabizelo "zablokovat".
"""
import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

_KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_UI = os.path.join(_KOREN, "static", "js", "00-ui.js")


@pytest.fixture
def klient(monkeypatch, tmp_path):
    import app as _app
    import db_init
    import mikrotik
    data = tmp_path / "data"
    data.mkdir()
    db = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setitem(mikrotik.data_store, "lists", [
        {"list": "blocked_ips", "address": "203.0.113.5",
         "creation_time": "2026-12-02 04:22:40", "timeout": "6d", "comment": "sentinel-auto"},
        {"list": "Syn_Flooder", "address": "198.51.100.7",
         "creation_time": "2026-12-02 05:00:00", "timeout": "", "comment": ""},
    ])
    monkeypatch.setitem(mikrotik.data_store, "connected", True)
    with TestClient(_app.app) as k:
        yield k, _app


def test_bez_prihlaseni_nic(klient):
    k, _ = klient
    assert k.get("/api/mikrotik/blocked").status_code == 401


def test_jen_seznam_blocked_ips(klient):
    k, app = klient
    k.cookies.set("sa_token", app._make_token("a"))
    d = k.get("/api/mikrotik/blocked").json()
    assert list(d["ips"]) == ["203.0.113.5"], "jine seznamy (Syn_Flooder) sem nepatri"
    assert d["ips"]["203.0.113.5"]["since"] == "2026-12-02 04:22:40"
    assert d["count"] == 1 and d["connected"] is True


def _blokovane_js():
    """Vytahne objekt Blokovane z 00-ui.js, aby sel otestovat v Node."""
    with open(_UI, encoding="utf-8") as f:
        src = f.read()
    od = src.index("const Blokovane = {")
    do = src.index("\n};", od) + 3
    return src[od:do]


@pytest.mark.skipif(not shutil.which("node"), reason="chybi node")
def test_utok_po_blokaci_se_pozna():
    """MikroTik pise cas s mezerou, utoky s `T` — oboje mistni cas."""
    js = _blokovane_js() + """
    Blokovane.mapa.set('203.0.113.5', {od: new Date('2026-12-02T04:22:40').getTime(), komentar: ''});
    console.log(JSON.stringify({
        tesne_po:   Blokovane.poBlokaci('203.0.113.5', '2026-12-02T04:22:45.120000'),
        za_minutu:  Blokovane.poBlokaci('203.0.113.5', '2026-12-02T04:23:30'),
        o_13h_pozd: Blokovane.poBlokaci('203.0.113.5', '2026-12-02T17:56:29.039917'),
        jina_ip:    Blokovane.poBlokaci('198.51.100.9', '2026-12-02T17:56:29'),
        bez_casu:   Blokovane.poBlokaci('203.0.113.5', ''),
    }));
    """
    v = json.loads(subprocess.run(["node", "-e", js], capture_output=True,
                                  text=True, check=True).stdout)
    assert v["tesne_po"] is False, "do minuty je to jeste normalni"
    assert v["za_minutu"] is False
    assert v["o_13h_pozd"] is True, "utok dlouho po blokaci = blokace neucinkuje"
    assert v["jina_ip"] is False
    assert v["bez_casu"] is False


def test_historie_nenabizi_blokovat_uz_blokovane():
    with open(os.path.join(_KOREN, "static", "js", "02-devices.js"), encoding="utf-8") as f:
        src = f.read()
    assert "(showBlock && !_bi)" in src
    assert "${blokStitek}${blockBtn}" in src

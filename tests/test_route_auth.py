"""Kazda routa musi mit autentizaci, nebo byt na seznamu verejnych.

Zapisujici endpointy bez autentizace jsou nejhorsi pripad: mezi nimi byly
i cesty, ktere prenastavuji most do Sentinelu nebo sahaji na firewall.
Nechranenych rout bylo 49, takze rucni vycet je nespolehlivy.

Test cte zdroj, ne bezici aplikaci — nova routa se odhali hned pri
commitu, ne az z provozu.
"""
import os
import re

import pytest

_APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "app.py")

# Cesty, ktere verejne BYT MUSI. Pridani do tohoto seznamu je vedome
# rozhodnuti a ma byt videt v diffu.
PUBLIC = {
    ("POST", "/api/login"),          # prihlasovaci formular
    ("POST", "/api/logout"),
    ("GET", "/api/auth/status"),     # zjisteni, zda jsem prihlasen
    ("GET", "/"),                    # SPA
    ("GET", "/sw.js"),               # service worker
    ("GET", "/manifest.webmanifest"),
    ("POST", "/api/webhook/{token}"),  # autentizace je token v ceste
    ("POST", "/api/heartbeat/{sid}"),  # autentizace je session id v ceste
    ("GET", "/api/public/config"),   # poloha domova (0,1°) pro verejny globus
}


def _routes():
    """[(metoda, cesta, ma_autentizaci)] ze zdroje app.py."""
    lines = open(_APP, encoding="utf-8").read().split("\n")
    found = []
    i = 0
    while i < len(lines):
        m = re.match(r'@app\.(get|post|put|delete|patch)\("([^"]+)"',
                     lines[i].strip())
        if not m:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not re.match(r"\s*(async )?def ", lines[j]):
            j += 1
        k = j + 1
        body = []
        while k < len(lines) and not lines[k].strip().startswith("@app."):
            body.append(lines[k])
            k += 1
        found.append((m.group(1).upper(), m.group(2),
                      "_is_authed" in "\n".join(body)))
        i = k
    return found


def test_nejake_routy_se_nasly():
    """Pojistka proti tomu, ze se regex rozbije a test projde naprazdno."""
    assert len(_routes()) > 50


@pytest.mark.parametrize("method,path", [
    (m, p) for m, p, authed in _routes() if not authed
])
def test_routa_bez_autentizace_je_na_seznamu(method, path):
    assert (method, path) in PUBLIC, (
        f"{method} {path} nema _is_authed a neni na seznamu verejnych cest. "
        "Bud doplnit autentizaci, nebo vedome pridat do PUBLIC.")


def test_zadny_zapis_mimo_seznam():
    """Zapis bez autentizace je nejhorsi pripad — hlidame zvlast."""
    bad = [(m, p) for m, p, a in _routes()
           if not a and m != "GET" and (m, p) not in PUBLIC]
    assert bad == [], f"zapisujici routy bez autentizace: {bad}"


def test_mikrotik_a_bridge_vyzaduji_admina():
    """Firewall a most do Sentinelu nesmi stacit viewer ani read-only token."""
    src = open(_APP, encoding="utf-8").read()
    for path in ("/api/mikrotik/block", "/api/mikrotik/unblock",
                 "/api/mikrotik/rule/toggle", "/api/sentinel/configure",
                 "/api/sentinel/reset"):
        idx = src.index(f'"{path}"')
        window = src[idx:idx + 600]
        assert "require_admin=True" in window, f"{path} nevyzaduje admina"

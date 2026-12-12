"""Nepřihlášenému se musí říct, že se má přihlásit.

Data z API jsou za přihlášením. Frontend na odpověď 401 reagoval jen na
jediném místě z devadesáti devíti volání `fetch` — jinde se odpověď
zahodila a nevykreslilo se nic, takže uživatel viděl prázdné panely bez
jakékoli hlášky. Řeší to jeden obal nad `fetch`; test hlídá, že tam
zůstane a že si nevezme i přihlašovací cestu.
"""
import os
import re
import unittest

_KOREN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_UI = os.path.join(_KOREN, "static", "js", "00-ui.js")
_HTML = os.path.join(_KOREN, "static", "index.html")


def _zdroj(cesta):
    with open(cesta, encoding="utf-8") as f:
        return f.read()


class TestHlaskaO401(unittest.TestCase):

    def setUp(self):
        self.ui = _zdroj(_UI)

    def test_obal_nad_fetch_existuje(self):
        self.assertIn("window.fetch = async function", self.ui)
        self.assertIn("r.status === 401", self.ui)

    def test_obal_je_v_prvnim_nactenem_souboru(self):
        """Pozdeji nactene moduly uz volaji fetch — obal musi byt driv."""
        html = _zdroj(_HTML)
        poradi = re.findall(r'static/js/(\d\d)-[a-z]+\.js', html)
        self.assertTrue(poradi, "v index.html nejsou skripty")
        self.assertEqual(poradi[0], "00",
                         "00-ui.js se musi nacitat jako prvni")

    def test_prihlasovaci_cesta_je_vyjimka(self):
        """Tam 401 znamena spatne udaje a hlasku ukazuje formular."""
        self.assertIn("'/api/login'", self.ui)

    def test_hlaska_se_neopakuje(self):
        """Paralelni dotazy by ji jinak zobrazily nekolikrat."""
        self.assertIn("uzOznameno", self.ui)

    def test_odpoved_se_vraci_nezmenena(self):
        """Volajici musi dal dostat svou odpoved, vcetne stavoveho kodu."""
        self.assertRegex(self.ui, r"return r;")

    def test_vyhodnoceni_nesmi_rozbit_odpoved(self):
        self.assertIn("catch (e)", self.ui)

    def test_overlay_se_odkryva(self):
        self.assertIn("classList.remove('hidden')", self.ui)
        self.assertIn("login-overlay", self.ui)


if __name__ == "__main__":
    unittest.main()

    def test_neprihlasenemu_okno_samo_nevyskoci(self):
        """Neprihlaseny ma videt globus a tlacitko LOGIN, ne okno pres nej.
        Samo se okno otevre jen pri vyprseni existujiciho prihlaseni."""
        self.assertIn("_isAuthenticated", self.ui)


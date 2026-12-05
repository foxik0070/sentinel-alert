"""Cas z nginx logu se uklada jako ISO.

Monitor proxy ukladal do `ts` datum tak, jak ho pise nginx (`31/Oct/2026`).
Retezcove porovnani pak `31/Oct/...` radilo NAD kazde `2026-...`, takze
takove radky splnily kazde `ts >= ...`: statistiky "za poslednich N minut"
je pocitaly vzdy (v provozu vyslo 21 tisic utoku za 15 minut) a uklid podle
stari je nikdy nesmazal.
"""
import proxy_monitor as p


def test_prevod_na_iso():
    assert p._iso_cas("31/Oct/2026", "00:32:02") == "2026-10-31T00:32:02"
    assert p._iso_cas("01/Jan/2027", "23:59:59") == "2027-01-01T23:59:59"


def test_vsechny_mesice():
    for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1):
        assert p._iso_cas("15/%s/2026" % m, "12:00:00") == "2026-%02d-15T12:00:00" % i


def test_iso_se_radi_spravne():
    """To je cela podstata: ISO cas se musi radit jako cas."""
    stary = p._iso_cas("31/Oct/2026", "00:00:00")
    novy = "2026-12-02T18:00:00"
    assert stary < novy


def test_nerozpoznany_tvar_nerozbije_porovnani():
    v = p._iso_cas("nesmysl", "10:00:00")
    assert v[:2] == "20" and v[4] == "-"

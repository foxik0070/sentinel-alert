"""Time from the nginx log is stored as ISO.

The proxy monitor stored the date in `ts` the way nginx writes it (`31/Oct/2026`).
String comparison then sorted `31/Oct/...` ABOVE every `2026-...`, so
such rows satisfied every `ts >= ...`: "last N minutes" statistics
always counted them (in production it came out as 21 thousand attacks in 15 minutes) and age-based
cleanup never deleted them.
"""
import proxy_monitor as p


def test_conversion_to_iso():
    assert p._iso_time("31/Oct/2026", "00:32:02") == "2026-10-31T00:32:02"
    assert p._iso_time("01/Jan/2027", "23:59:59") == "2027-01-01T23:59:59"


def test_all_months():
    for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun",
                           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1):
        assert p._iso_time("15/%s/2026" % m, "12:00:00") == "2026-%02d-15T12:00:00" % i


def test_iso_sorts_correctly():
    """That is the whole point: ISO time must sort as time."""
    old = p._iso_time("31/Oct/2026", "00:00:00")
    new = "2026-12-02T18:00:00"
    assert old < new


def test_unrecognized_format_does_not_break_comparison():
    v = p._iso_time("nesmysl", "10:00:00")
    assert v[:2] == "20" and v[4] == "-"

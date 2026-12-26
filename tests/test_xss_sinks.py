"""Text that comes from outside (ISP / organisation names, hostnames on the LAN, log sources, third-party
intel) must never reach the page as HTML. These checks pin the sinks found in the security audit;
the full behaviour was verified in a browser by feeding markup into every field."""
import pathlib
import re

JS = pathlib.Path(__file__).resolve().parent.parent / "static" / "js"


def _src(name):
    return (JS / name).read_text(encoding="utf-8")


def _block(src, start, length=900):
    i = src.index(start)
    return src[i:i + length]


def test_globe_point_label_escapes_every_value():
    blk = _block(_src("01-globe.js"), ".pointLabel(d =>", 900).split(".labelsData(")[0]
    interp = re.findall(r"\$\{([^}]*)\}", blk)
    assert interp
    for ex in interp:
        assert ex.strip().startswith(("_escHtml(", "tr(")), ex


def test_topology_labels_are_escaped_and_coordinates_numeric():
    blk = _block(_src("04-topology.js"), "(topoData.nodes || []).forEach", 900)
    assert "_escHtml(n.label" in blk and "_escHtml(n.mac)" in blk
    assert "Number(n.x)" in blk and "Number(n.y)" in blk


def test_log_row_source_is_text_not_markup():
    blk = _block(_src("02-devices.js"), "function pushLog", 2200)
    assert "srcEl.textContent = l.source" in blk
    assert "${l.source" not in blk


def test_third_party_intel_is_escaped():
    blk = _block(_src("11-ux.js"), "async function ipEnrich", 1800)
    for needle in ("_escHtml(S.org", "_escHtml(G.name", "_escHtml(G.classification"):
        assert needle in blk, needle


def test_country_and_history_templates_escape_addresses_and_protocols():
    g = _src("01-globe.js")
    assert "${_escHtml(ip)}" in g
    d = _src("02-devices.js")
    assert 'data-proto="${escape(proto)}"' in d and 'data-protocol="${escape(L.protocol' in d


def test_database_viewer_escapes_every_cell_and_header():
    src = _src("07-netmap.js")
    blk = src[src.index("async function dbvLoadLogs"):src.index("function dbvUpdateDeleteBtn")]
    assert 'title="${_escHtml(v)}">${_escHtml(v)}</td>' in blk
    assert 'data-id="${_escHtml(id)}"' in blk and 'data-col="${_escHtml(c)}"' in blk
    assert 'title="${v}"' not in blk and "${escape(" not in blk

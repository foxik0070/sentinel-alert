"""Cluster colours in the list of logged-in users.

Requirement: split users by cluster and distinguish them by colour. The palette is
checked by a validator against the dark background #06121a (CVD ΔE 8.4, contrast
of all >= 3:1) — it must not be changed by eye.
"""
import os
import re

import pytest

_JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'static', 'js', '02-devices.js')


@pytest.fixture(scope="module")
def js():
    return open(_JS, encoding='utf-8').read()


def test_order_from_config(js, monkeypatch):
    """The cluster order is an instance setting, not a constant in the code."""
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
    """Values that passed the validator. A change = run the validator again."""
    colors = re.search(r"CLUSTER_COLORS = \[(.*?)\]", js, re.S).group(1)
    for hexv in ('#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#9085e9'):
        assert hexv in colors, f"{hexv} chybi v palete"


def test_order_is_truncated_to_palette():
    """More clusters than colours: the extra ones get "other", no cycling."""
    core = open(_JS.replace("02-devices.js", "03-core.js"), encoding="utf-8").read()
    assert "cfg.cluster_order.slice(0, CLUSTER_COLORS.length)" in core


def test_colors_are_not_cycled(js):
    """The 9th cluster must not get someone else's colour — it falls into 'other'."""
    assert 'CLUSTER_OTHER' in js
    assert '% CLUSTER_COLORS.length' not in js, "modulo = cyklovani barev"


def test_cluster_name_is_always_shown(js):
    """Identity must not rest on colour alone (colour blindness, print)."""
    assert 'key.toUpperCase()' in js, "the cluster name must be shown next to the colour"


def test_globe_colors_by_cluster(js):
    assert 'clusterColor(u.cluster)' in js, "arcs on the globe have the cluster colour"

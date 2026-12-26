"""Country and ASN rules for automatic blocking ([mikrotik] geo_block_*, geo_allow_*).

An address from a listed country or ASN is blocked on its first hit instead of after the usual threshold. Allow lists
win over block lists, and `auto_block_ignore` (networks) still wins over everything. Only single attackers are blocked,
never whole ranges; an address whose location is unknown never matches.
"""
import re

import geoip

_CC = re.compile(r"^[A-Za-z]{2}$")
_ASN = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


def parse(text):
    """'cn, RU, AS64496, 64497' -> ({'CN', 'RU'}, {64496, 64497}); anything else is ignored."""
    countries, asns = set(), set()
    for tok in str(text or "").replace(";", ",").split(","):
        tok = tok.strip()
        if _CC.match(tok):
            countries.add(tok.upper())
        else:
            m = _ASN.match(tok)
            if m and int(m.group(1)) < 2 ** 32:
                asns.add(int(m.group(1)))
    return countries, asns


def _where(ip):
    return geoip.lookup_country_code(ip), geoip.lookup_asn_number(ip)


class Rules:
    def __init__(self, block_countries, block_asns, allow_countries, allow_asns):
        self.block_c, _ = parse(block_countries)
        _, self.block_a = parse(block_asns)
        self.allow_c, _ = parse(allow_countries)
        _, self.allow_a = parse(allow_asns)

    @property
    def enabled(self):
        return bool(self.block_c or self.block_a)

    def match(self, ip):
        """The reason ('country CN', 'asn 64500') to block `ip` on the first hit, or None."""
        if not self.enabled:
            return None
        cc, asn = _where(ip)
        if (cc and cc in self.allow_c) or (asn and asn in self.allow_a):
            return None
        if cc and cc in self.block_c:
            return "country " + cc
        if asn and asn in self.block_a:
            return f"asn {asn}"
        return None

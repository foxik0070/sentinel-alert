"""Addresses the server never calls on anybody's behalf: cloud metadata and link-local ones. A service check or a
webhook set by an administrator account could otherwise read what the machine itself is told there."""
import ipaddress
import socket
import urllib.request
from urllib.parse import urlsplit

_METADATA = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"),
             ipaddress.ip_network("fd00:ec2::254/128"), ipaddress.ip_network("100.100.100.200/32"))
REFUSED = "link-local and metadata addresses are not allowed"


def forbidden(host: str) -> bool:
    """True when the name is, or resolves to, such an address. An unknown name is not: the call fails by itself."""
    host = (host or "").strip().strip("[]").split("%")[0]
    if not host:
        return False
    try:
        found = [info[4][0] for info in socket.getaddrinfo(host, None)]
    except (OSError, UnicodeError):
        return False
    for text in found:
        addr = ipaddress.ip_address(text.split("%")[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if any(addr in net for net in _METADATA):
            return True
    return False


def check_url(url: str) -> None:
    if forbidden(urlsplit(url).hostname or ""):
        raise ValueError(REFUSED)


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def urlopen(req, timeout, context=None):
    """urllib.request.urlopen that refuses those addresses, also after a redirect."""
    check_url(req.full_url)
    handlers = [_Redirects] + ([urllib.request.HTTPSHandler(context=context)] if context else [])
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)

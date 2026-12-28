"""TLS context for outbound connections that carry credentials or events (PiHole, SIEM).

Certificate verification is ON unless the operator turns it off for that one service
(`verify_tls = false`); `ca_bundle` points at a private CA or the service's own certificate.
"""
import ssl


def make(verify: bool = True, ca_bundle: str = "") -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context(cafile=ca_bundle or None)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

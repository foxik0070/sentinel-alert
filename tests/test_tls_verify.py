"""PiHole and SIEM clients verify the server certificate unless the operator turns it off for that service."""
import ssl

import tlsctx


def test_verification_is_on_by_default():
    c = tlsctx.make()
    assert c.verify_mode == ssl.CERT_REQUIRED and c.check_hostname is True


def test_can_be_turned_off_explicitly():
    c = tlsctx.make(False)
    assert c.verify_mode == ssl.CERT_NONE and c.check_hostname is False


def test_pihole_and_siem_use_the_helper_not_their_own_unverified_context():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    for f in ("pihole.py", "siem_export.py"):
        src = (root / f).read_text(encoding="utf-8")
        assert "CERT_NONE" not in src and "check_hostname = False" not in src, f
        assert "tlsctx.make(" in src, f


def test_pihole_start_applies_the_setting():
    import pihole
    pihole.start([], "", "", verify_tls=False)
    assert pihole._ctx.verify_mode == ssl.CERT_NONE
    pihole.start([], "", "")
    assert pihole._ctx.verify_mode == ssl.CERT_REQUIRED


def test_siem_flush_uses_configured_verification(monkeypatch):
    import siem_export
    seen = {}

    class _R:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b'{"errors": false}'

    def fake(req, timeout=None, context=None):
        seen["mode"] = context.verify_mode
        return _R()
    monkeypatch.setattr(siem_export.urllib.request, "urlopen", fake)
    siem_export.configure("https://siem.example.com", verify_tls=True)
    siem_export._flush([{"a": 1}])
    assert seen["mode"] == ssl.CERT_REQUIRED
    siem_export.configure("https://siem.example.com", verify_tls=False)
    siem_export._flush([{"a": 1}])
    assert seen["mode"] == ssl.CERT_NONE


def test_conf_defaults_to_verifying():
    import conf
    assert conf.PIHOLE_VERIFY_TLS is True and conf.SIEM_VERIFY_TLS is True


def test_arp_scan_called_without_sudo_when_root(monkeypatch):
    # `sudo` fails under NoNewPrivileges; a root process does not need it
    import scanner
    monkeypatch.setattr(scanner.os, "geteuid", lambda: 0)
    assert scanner._arp_command()[0] == "arp-scan"
    monkeypatch.setattr(scanner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(scanner, "_has_net_raw", lambda: False)
    assert scanner._arp_command()[:2] == ["sudo", "-n"]
    monkeypatch.setattr(scanner, "_has_net_raw", lambda: True)          # the packaged unit grants the capability
    assert scanner._arp_command()[0] == "arp-scan"


def test_ssh_control_path_follows_the_environment(monkeypatch):
    import sshopts
    monkeypatch.delenv("SENTINEL_SSH_CONTROL_DIR", raising=False)
    assert sshopts.control_opts() == []
    monkeypatch.setenv("SENTINEL_SSH_CONTROL_DIR", "/run/sentinel-alert/")
    assert sshopts.control_opts() == ["-o", "ControlPath=/run/sentinel-alert/cm-%C"]


def test_every_ssh_call_uses_the_control_path_option():
    import pathlib, re
    root = pathlib.Path(__file__).resolve().parent.parent
    for f in ("mikrotik.py", "proxy_monitor.py", "collector.py"):
        src = (root / f).read_text(encoding="utf-8")
        calls = re.findall(r'"ssh",\s*(\*sshopts\.control_opts\(\),)?', src)
        assert calls and all(calls), f

"""A two-factor code is accepted once: one seen or overheard cannot be used again."""
import totp


def test_a_code_works_once(monkeypatch):
    now = 1_800_000_000
    monkeypatch.setattr(totp.time, "time", lambda: now)
    secret = totp.generate_secret()
    step = now // 30
    assert totp.verify_once(secret, totp._hotp(secret, step))
    assert not totp.verify_once(secret, totp._hotp(secret, step))       # the same code again
    assert not totp.verify_once(secret, totp._hotp(secret, step - 1))   # nor an older one
    assert totp.verify_once(secret, totp._hotp(secret, step + 1))
    other = totp.generate_secret()                                       # another secret counts for itself
    assert totp.verify_once(other, totp._hotp(other, step))
    assert not totp.verify_once(secret, "abc")


def test_login_and_disable_use_the_single_use_check():
    import pathlib
    src = (pathlib.Path(totp.__file__).parent / "routes" / "auth.py").read_text(encoding="utf-8")
    assert "totp.verify_once(conf.AUTH_TOTP_SECRET, code)" in src
    assert "totp.verify(conf.AUTH_TOTP_SECRET" not in src

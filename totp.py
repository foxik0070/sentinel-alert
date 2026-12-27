"""TOTP (RFC 6238) purely from the stdlib — no external dependencies.

Compatible with Google Authenticator / Aegis (SHA1, 6 digits, 30s step).
"""
import base64
import hashlib
import hmac
import os
import struct
import threading
import time


def generate_secret() -> str:
    """Random base32 secret (without padding), 160 bits."""
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    # base32 decoding requires padding to a multiple of 8
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def verify(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verifies the code with a tolerance of ±window steps (against clock drift)."""
    if not secret_b32 or not code:
        return False
    code = code.strip().replace(" ", "")
    if not code.isdigit():
        return False
    counter = int(time.time()) // 30
    for w in range(-window, window + 1):
        try:
            if hmac.compare_digest(_hotp(secret_b32, counter + w), code):
                return True
        except Exception:
            return False
    return False


# time step of the last accepted code per secret; in memory, a restart forgets it
_last_step: dict = {}
_last_step_lock = threading.Lock()


def verify_once(secret_b32: str, code: str, window: int = 1) -> bool:
    """verify() that accepts only a code newer than the last accepted one."""
    if not verify(secret_b32, code, window):
        return False
    code = code.strip().replace(" ", "")
    counter = int(time.time()) // 30
    with _last_step_lock:
        for step in range(counter - window, counter + window + 1):
            if step > _last_step.get(secret_b32, 0) and hmac.compare_digest(_hotp(secret_b32, step), code):
                _last_step[secret_b32] = step
                return True
    return False


def provisioning_uri(secret_b32: str, account: str, issuer: str = "Sentinel-Alert") -> str:
    """otpauth:// URI for QR / manual entry into an authenticator."""
    from urllib.parse import quote
    label = quote(f"{issuer}:{account}")
    return (f"otpauth://totp/{label}?secret={secret_b32}"
            f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30")

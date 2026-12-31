"""Files encrypted for a public key, in the format of the tool `age` (https://age-encryption.org/v1): X25519, HKDF-SHA256
and ChaCha20-Poly1305 over chunks of 64 KiB whose nonce holds their order and marks the last one. A changed, swapped,
missing or added chunk is refused. Whoever holds the private key can open the file with the standard tool too, without
Sentinel: `age -d -i key.txt file.age`. Only one kind of recipient is known here, X25519.

The public key encrypts and does not sign: anybody who knows it can make such a file. That a file opens says it was made
for this key, not who made it.

The same file is in Sentinel Commander and in Sentinel Alert.
"""
import base64
import hashlib
import hmac
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK = 64 * 1024
TAG = 16
INTRO = b"age-encryption.org/v1\n"
INFO = b"age-encryption.org/v1/X25519"
SECRET = "age-secret-key-"
MAX_HEADER = 64 * 1024


class AgeError(ValueError):
    """The file or the key cannot be used. `code` is for the interface; the text never holds a key."""
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


# ── keys: bech32 (BIP 173) ──────────────────────────────────────────────
_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            chk ^= g if top >> i & 1 else 0
    return chk


def _expand(prefix):
    return [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]


def _regroup(data, have, want, pad):
    acc = bits = 0
    out = []
    for v in data:
        acc = acc << have | v
        bits += have
        while bits >= want:
            bits -= want
            out.append(acc >> bits & (1 << want) - 1)
    if pad and bits:
        out.append(acc << want - bits & (1 << want) - 1)
    elif not pad and (bits >= have or acc & (1 << bits) - 1):
        raise ValueError("padding")
    return out


def _encode(prefix, raw):
    data = _regroup(raw, 8, 5, True)
    check = _polymod(_expand(prefix) + data + [0] * 6) ^ 1
    return prefix + "1" + "".join(_CHARS[d] for d in data + [check >> 5 * (5 - i) & 31 for i in range(6)])


def _decode(prefix, text):
    if text not in (text.lower(), text.upper()):
        raise ValueError("mixed case")
    head, _, tail = text.lower().rpartition("1")
    data = [_CHARS.index(c) for c in tail]
    if head != prefix or len(data) < 6 or _polymod(_expand(head) + data) != 1:
        raise ValueError("checksum")
    raw = bytes(_regroup(data[:-6], 5, 8, False))
    if len(raw) != 32:
        raise ValueError("length")
    return raw


def _raw(public):
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def new_identity():
    """-> (private key, public key) as text, the same as `age-keygen` makes."""
    key = X25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return _encode(SECRET, raw).upper(), _encode("age", _raw(key.public_key()))


def recipient(text):
    """The public key as 32 bytes."""
    text = str(text or "").strip()
    if text.lower().startswith(SECRET):
        raise AgeError("private_key", "this is the private key; only the public one (age1...) belongs here")
    try:
        return _decode("age", text)
    except ValueError:
        raise AgeError("bad_key", "this is not a public key of age (age1...)") from None


def identities(text):
    """The private keys of a key file: one to a line, `#` starts a comment, as the tool writes it."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            try:
                out.append(X25519PrivateKey.from_private_bytes(_decode(SECRET, line)))
            except ValueError:
                raise AgeError("bad_identity", "the key file holds a line that is not a private key of age (AGE-SECRET-KEY-1...)") from None
    if not out:
        raise AgeError("bad_identity", "the key file holds no private key")
    return out


def fingerprint(public):
    """16 characters that name a public key (text or 32 bytes) for people."""
    return hashlib.sha256(public if isinstance(public, bytes) else recipient(public)).hexdigest()[:16]


def identity_fingerprint(key):
    return fingerprint(_raw(key.public_key()))


# ── the header ──────────────────────────────────────────────────────────
def _b64(raw):
    return base64.b64encode(raw).rstrip(b"=")


def _unb64(text):
    raw = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    if _b64(raw) != text:
        raise ValueError("base64")
    return raw


def _hkdf(secret, salt, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def _mac(file_key, header):
    return hmac.new(_hkdf(file_key, b"", b"header"), header, hashlib.sha256).digest()


def _damaged(what="the header is damaged"):
    return AgeError("damaged", what)


def _read_header(f):
    """-> ([(arguments, body)] of the recipients, the text under the MAC, the MAC)"""
    text, stanzas = b"", []

    def line():
        nonlocal text
        got = f.readline(4096)
        if not got.endswith(b"\n") or len(text) > MAX_HEADER:
            raise _damaged()
        text += got
        return got[:-1]

    if f.read(len(INTRO)) != INTRO:
        raise AgeError("damaged", "this is not a file of age")
    text = INTRO
    try:
        while True:
            got = line()
            if got.startswith(b"--- "):
                return stanzas, text[:-len(got) - 1] + b"---", _unb64(got[4:])
            if not got.startswith(b"-> "):
                raise _damaged()
            body = b""
            while True:
                part = line()
                body += _unb64(part)
                if len(part) < 64:
                    break
                if len(part) > 64:
                    raise _damaged()
            stanzas.append((got[3:].split(b" "), body))
    except AgeError:
        raise
    except ValueError:
        raise _damaged() from None


def _file_key(stanzas, keys):
    for args, body in stanzas:
        if args[0] != b"X25519":
            continue
        try:
            share = _unb64(args[1]) if len(args) == 2 else b""
        except ValueError:
            share = b""
        if len(share) != 32 or len(body) != 32:
            raise _damaged()
        for key in keys:
            try:
                secret = key.exchange(X25519PublicKey.from_public_bytes(share))
                return ChaCha20Poly1305(_hkdf(secret, share + _raw(key.public_key()), INFO)).decrypt(bytes(12), body, None)
            except (InvalidTag, ValueError):            # made for another key
                continue
    raise AgeError("wrong_key", "the file was encrypted for another key")


def _nonce(n, last):
    return n.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


# ── the contents ────────────────────────────────────────────────────────
class Writer:
    """Encrypts what is written into `raw`. Without close() the file has no last chunk and nobody can read it as whole."""
    def __init__(self, raw, public):
        file_key = os.urandom(16)
        one_time = X25519PrivateKey.generate()
        share = _raw(one_time.public_key())
        wrap = _hkdf(one_time.exchange(X25519PublicKey.from_public_bytes(public)), share + public, INFO)
        header = INTRO + b"-> X25519 " + _b64(share) + b"\n" + _b64(ChaCha20Poly1305(wrap).encrypt(bytes(12), file_key, None)) + b"\n---"
        salt = os.urandom(16)
        raw.write(header + b" " + _b64(_mac(file_key, header)) + b"\n" + salt)
        self._raw, self._n, self._rest = raw, 0, bytearray()
        self._aead = ChaCha20Poly1305(_hkdf(file_key, salt, b"payload"))

    def _put(self, data, last):
        self._raw.write(self._aead.encrypt(_nonce(self._n, last), data, None))
        self._n += 1

    def write(self, data):
        self._rest += data
        while len(self._rest) > CHUNK:                  # a full chunk stays until it is known that it is not the last one
            self._put(bytes(self._rest[:CHUNK]), False)
            del self._rest[:CHUNK]
        return len(data)

    def flush(self):
        pass

    def close(self):
        if self._raw is not None:
            self._put(bytes(self._rest), True)
            self._raw = None


class Reader:
    """Reads the contents back. Gives out nothing that was not verified; ends only after the chunk marked as the last one."""
    def __init__(self, raw, keys):
        stanzas, header, mac = _read_header(raw)
        file_key = _file_key(stanzas, keys)
        if len(file_key) != 16 or not hmac.compare_digest(_mac(file_key, header), mac):
            raise _damaged()
        salt = raw.read(16)
        if len(salt) != 16:
            raise _damaged("the file is cut off")
        self._aead = ChaCha20Poly1305(_hkdf(file_key, salt, b"payload"))
        self._raw, self._n, self._buf, self._end = raw, 0, b"", False
        self._next = raw.read(CHUNK + TAG)

    def _chunk(self):
        data, self._next = self._next, self._raw.read(CHUNK + TAG)
        last = not self._next
        try:
            out = self._aead.decrypt(_nonce(self._n, last), data, None)
        except (InvalidTag, ValueError):
            raise _damaged("the contents are damaged or cut off (part %d)" % (self._n + 1)) from None
        if last and not out and self._n:
            raise _damaged("the contents are damaged (empty end)")
        self._n += 1
        self._end = last
        return out

    def read(self, size=-1):
        out = [self._buf]
        have = len(self._buf)
        while not self._end and (size is None or size < 0 or have < size):
            out.append(self._chunk())
            have += len(out[-1])
        data = b"".join(out)
        if size is None or size < 0:
            size = len(data)
        self._buf = data[size:]
        return data[:size]


def look(path):
    """What can be told without the private key: the header and the length are those of a whole file. Raises AgeError."""
    with open(path, "rb") as f:
        stanzas, _, mac = _read_header(f)
        rest = os.fstat(f.fileno()).st_size - f.tell() - 16
    if not stanzas or len(mac) != 32 or rest < TAG or 0 < rest % (CHUNK + TAG) < TAG + (rest > CHUNK + TAG):
        raise _damaged("the file is cut off")


def holds_private_key(data):
    return re.search(rb"AGE-SECRET-KEY-1[0-9A-Z]{20}", data, re.I) is not None

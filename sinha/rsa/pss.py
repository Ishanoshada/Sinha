"""RSA-PSS signatures using the Sinha sponge (hash dom 13, H dom 14, mask dom 12)."""

from __future__ import annotations

import os

from ..core import xof
from ..encoding import _ct_eq, _from_letters, _group, _to_letters
from .constants import D_MASK, D_MSG, D_PSS, HLEN, SALT_LEN
from .keys import PrivateKey, PublicKey
from .oaep import _xor


def _message_hash(message: bytes | bytearray | memoryview | str) -> bytes:
    data = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    return xof(data, HLEN, D_MSG)


def sign(
    message: bytes | bytearray | memoryview | str,
    private: PrivateKey,
    *,
    group: int = 8,
) -> str:
    """Sign ``message`` (text or bytes); returns the signature as Sinhala letters."""
    public = private.public
    em_len = public.size
    salt = os.urandom(SALT_LEN)
    h = xof(b"\x00" * 8 + _message_hash(message) + salt, HLEN, D_PSS)
    db = b"\x00" * (em_len - SALT_LEN - HLEN - 2) + b"\x01" + salt
    masked = bytearray(_xor(db, xof(h, len(db), D_MASK)))
    masked[0] &= 0x7F                                     # emBits = bits - 1
    block = bytes(masked) + h + b"\xbc"
    sig = private._raw(int.from_bytes(block, "big")).to_bytes(public.size, "big")
    return _group(_to_letters(sig + b"\x00" * (-len(sig) % 3)), group)


def verify(
    message: bytes | bytearray | memoryview | str,
    signature: str,
    public: PublicKey,
) -> bool:
    """Return True / False; never raises on malformed input."""
    try:
        raw = _from_letters(signature)
        k = public.size
        if len(raw) != k + (-k % 3) or any(raw[k:]):
            return False
        value = int.from_bytes(raw[:k], "big")
        if value >= public.n:
            return False
        block = pow(value, public.e, public.n).to_bytes(k, "big")
        if block[-1] != 0xBC or block[0] & 0x80:
            return False
        masked, h = block[:k - HLEN - 1], block[k - HLEN - 1:-1]
        db = bytearray(_xor(masked, xof(h, len(masked), D_MASK)))
        db[0] &= 0x7F
        zeros = k - SALT_LEN - HLEN - 2
        if any(db[:zeros]) or db[zeros] != 1:
            return False
        salt = bytes(db[zeros + 1:])
        return _ct_eq(h, xof(b"\x00" * 8 + _message_hash(message) + salt, HLEN, D_PSS))
    except Exception:
        return False

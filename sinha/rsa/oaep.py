"""RSA-OAEP using the Sinha sponge as hash (domain 11) and mask function (domain 12)."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from ..core import xof
from ..encoding import _ct_eq
from .constants import D_LABEL, D_MASK, HLEN

if TYPE_CHECKING:
    from .keys import PrivateKey, PublicKey


def _xor(a: bytes | bytearray, b: bytes | bytearray) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_encode(message: bytes, k: int, label: bytes = b"") -> bytes:
    """EME-OAEP encode ``message`` into a ``k``-byte block."""
    if len(message) > k - 2 * HLEN - 2:
        raise ValueError("message too long for OAEP")
    db = (xof(label, HLEN, D_LABEL)
          + b"\x00" * (k - len(message) - 2 * HLEN - 2) + b"\x01" + message)
    seed = os.urandom(HLEN)
    masked_db = _xor(db, xof(seed, len(db), D_MASK))
    masked_seed = _xor(seed, xof(masked_db, HLEN, D_MASK))
    return b"\x00" + masked_seed + masked_db


def oaep_decode(block: bytes, label: bytes = b"") -> bytes | None:
    """Return the message, or None. All checks are folded into one flag (no early exit)."""
    first, masked_seed, masked_db = block[0], block[1:1 + HLEN], block[1 + HLEN:]
    seed = _xor(masked_seed, xof(masked_db, HLEN, D_MASK))
    db = _xor(masked_db, xof(seed, len(masked_db), D_MASK))
    ok = (first == 0) & _ct_eq(db[:HLEN], xof(label, HLEN, D_LABEL))
    rest, index, found = db[HLEN:], 0, 0
    for i, byte in enumerate(rest):
        is_one = (byte == 1) & (not found)
        index = i if is_one else index
        found |= is_one
        ok &= not (not found and byte != 0)
    ok &= bool(found)
    return rest[index + 1:] if ok else None


def rsa_encrypt_key(public: PublicKey, message: bytes, label: bytes = b"") -> bytes:
    """Textbook RSA over an OAEP block (internal; used only to wrap a session key)."""
    block = oaep_encode(message, public.size, label)
    return pow(int.from_bytes(block, "big"), public.e, public.n).to_bytes(public.size, "big")


def rsa_decrypt_key(private: PrivateKey, ciphertext: bytes, label: bytes = b"") -> bytes | None:
    """Inverse of :func:`rsa_encrypt_key`; returns None on any failure."""
    size = private.public.size
    value = int.from_bytes(ciphertext, "big")
    if len(ciphertext) != size or value >= private.public.n:
        return None
    return oaep_decode(private._raw(value).to_bytes(size, "big"), label)

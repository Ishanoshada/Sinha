"""Sinha sponge extendable-output function (rate 128 / capacity 384)."""

from __future__ import annotations

import unicodedata

from .constants import RATE
from .permutation import _p, _xor_into


def xof(data: bytes | bytearray | memoryview, outlen: int, domain: int) -> bytes:
    """Squeeze ``outlen`` bytes using the Sinha sponge and domain value."""
    state = bytearray(64)
    state[48:56] = b"SINHA-v2"
    state[56], state[57] = domain, RATE
    _p(state)
    data = bytes(data) + b"\x80"
    data += b"\x00" * (-len(data) % RATE)
    for i in range(0, len(data), RATE):
        _xor_into(state, 0, data[i:i + RATE])
        _p(state)
    out = bytearray()
    while len(out) < outlen:
        out.extend(state[:RATE])
        _p(state)
    return bytes(out[:outlen])


def _bytes(data: str | bytes | bytearray | memoryview, normalize: bool = True) -> bytes:
    if isinstance(data, str):
        if normalize:
            data = unicodedata.normalize("NFC", data)
        return data.encode("utf-8")
    return bytes(data)

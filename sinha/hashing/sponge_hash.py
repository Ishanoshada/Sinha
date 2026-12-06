"""Sinha sponge hash, MAC, and human-comparable fingerprint."""

from __future__ import annotations

import struct

from ..core import RATE, _bytes, _p, _xor_into
from ..encoding import _group, _to_letters

DOM_HASH: int = 8
DOM_MAC: int = 9
HASH_LETTERS: int = 43


def _letters(raw: bytes, count: int) -> str:
    raw = raw + b"\x00" * (-len(raw) % 3)
    return _to_letters(raw)[:count]


class SinhaHash:
    """Streaming sponge hash; domain 8 is hash and domain 9 is MAC."""

    def __init__(
        self,
        data: str | bytes | bytearray | memoryview = b"",
        domain: int = DOM_HASH,
        normalize: bool = True,
    ) -> None:
        state = bytearray(64)
        state[48:56] = b"SINHA-v2"
        state[56], state[57] = domain, RATE
        _p(state)
        self._st = state
        self._buf = b""
        self._norm = normalize
        if data:
            self.update(data)

    def update(self, data: str | bytes | bytearray | memoryview) -> SinhaHash:
        self._buf += _bytes(data, self._norm)
        size = len(self._buf) - len(self._buf) % RATE
        for i in range(0, size, RATE):
            _xor_into(self._st, 0, self._buf[i:i + RATE])
            _p(self._st)
        self._buf = self._buf[size:]
        return self

    def copy(self) -> SinhaHash:
        result = SinhaHash.__new__(SinhaHash)
        result._st, result._buf, result._norm = bytearray(self._st), self._buf, self._norm
        return result

    def digest(self, nbytes: int = 32) -> bytes:
        state = bytearray(self._st)
        last = self._buf + b"\x80"
        last += b"\x00" * (-len(last) % RATE)
        for i in range(0, len(last), RATE):
            _xor_into(state, 0, last[i:i + RATE])
            _p(state)
        out = bytearray()
        while len(out) < nbytes:
            out.extend(state[:RATE])
            _p(state)
        return bytes(out[:nbytes])

    def letters(self, n: int = HASH_LETTERS, group: int = 0) -> str:
        return _group(_letters(self.digest(3 * -(-n // 4)), n), group)


def sinha_hash(
    data: str | bytes | bytearray | memoryview,
    letters: int = HASH_LETTERS,
    group: int = 0,
    normalize: bool = True,
) -> str:
    """Hash ``data`` into ``letters`` Sinhala characters."""
    return SinhaHash(data, normalize=normalize).letters(letters, group)


def fingerprint(data: str | bytes | bytearray | memoryview, letters: int = 8) -> str:
    """Return a short human-comparable fingerprint (not collision-resistant)."""
    return sinha_hash(data, letters)


def sinha_mac(
    key: str | bytes | bytearray | memoryview,
    data: str | bytes | bytearray | memoryview,
    letters: int = 22,
) -> str:
    """Compute a sponge-based MAC tag in Sinhala letters."""
    key_bytes = _bytes(key, False)
    hasher = SinhaHash(
        struct.pack(">I", len(key_bytes)) + key_bytes,
        domain=DOM_MAC,
        normalize=False,
    )
    hasher.update(_bytes(data))
    return hasher.letters(letters)


def mac_verify(
    key: str | bytes | bytearray | memoryview,
    data: str | bytes | bytearray | memoryview,
    tag: str,
    letters: int = 22,
) -> bool:
    """Verify a MAC tag in constant time."""
    expected = sinha_mac(key, data, letters)
    if len(expected) != len(tag):
        return False
    diff = 0
    for left, right in zip(expected, tag):
        diff |= ord(left) ^ ord(right)
    return diff == 0

"""Non-cryptographic universal polynomial rolling hash mod (2^61 - 1)."""

from __future__ import annotations

import os
import unicodedata

from ..core import M64, _bytes, xof

DOM_ROLL: int = 10
P61: int = (1 << 61) - 1
_A64: int = 0x9E3779B97F4A7C15


class SinhaRoll:
    """Non-cryptographic polynomial hash for hash tables and text search."""

    def __init__(
        self,
        seed: str | bytes | bytearray | memoryview | None = None,
        normalize: bool = True,
    ) -> None:
        raw = os.urandom(16) if seed is None else _bytes(seed, False)
        self.base: int = int.from_bytes(xof(raw, 8, DOM_ROLL), "big") % (P61 - 1024) + 512
        self._norm: bool = normalize

    def _vals(self, value: str | bytes | bytearray | memoryview) -> list[int]:
        if isinstance(value, str):
            if self._norm:
                value = unicodedata.normalize("NFC", value)
            return [ord(char) + 1 for char in value]
        return [b + 1 for b in value]

    def hash(self, value: str | bytes | bytearray | memoryview) -> int:
        result = 0
        for item in self._vals(value):
            result = (result * self.base + item) % P61
        return result

    @staticmethod
    def bucket_of(value: int, count: int) -> int:
        scaled = (value * _A64) & M64
        return (scaled * count) >> 64

    def bucket(self, value: str | bytes | bytearray | memoryview, count: int) -> int:
        return self.bucket_of(self.hash(value), count)

    def find_all(self, text: str, pattern: str) -> list[int]:
        text_values = [ord(char) + 1 for char in text]
        pattern_values = [ord(char) + 1 for char in pattern]
        text_size, pattern_size = len(text_values), len(pattern_values)
        if pattern_size == 0 or pattern_size > text_size:
            return []
        pattern_hash = window_hash = 0
        for i in range(pattern_size):
            pattern_hash = (pattern_hash * self.base + pattern_values[i]) % P61
            window_hash = (window_hash * self.base + text_values[i]) % P61
        leading = pow(self.base, pattern_size - 1, P61)
        hits = []
        for i in range(text_size - pattern_size + 1):
            if (
                window_hash == pattern_hash
                and text_values[i:i + pattern_size] == pattern_values
            ):
                hits.append(i)
            if i + pattern_size < text_size:
                window_hash = (
                    (window_hash - text_values[i] * leading) * self.base
                    + text_values[i + pattern_size]
                ) % P61
        return hits

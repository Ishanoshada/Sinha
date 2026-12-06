"""Sinhala alphabet encoding, constant-time comparison, and key-string helpers."""

from __future__ import annotations

import os
import unicodedata

from ..core import xof

ALPHABET: list[str] = (
    [chr(c) for c in range(0x0D85, 0x0DC7) if unicodedata.category(chr(c)) == "Lo"]
    + [chr(c) for c in range(0x0DE6, 0x0DEB)]
)
assert len(ALPHABET) == 64 and len(set(ALPHABET)) == 64
_INDEX: dict[str, int] = {ch: i for i, ch in enumerate(ALPHABET)}


def _to_letters(data: bytes | bytearray) -> str:
    if len(data) % 3:
        raise ValueError("Encoded data length must be divisible by 3")
    out = []
    for i in range(0, len(data), 3):
        value = int.from_bytes(data[i:i + 3], "big")
        out.extend(ALPHABET[(value >> shift) & 63] for shift in (18, 12, 6, 0))
    return "".join(out)


def _from_letters(text: str) -> bytes:
    try:
        symbols = [_INDEX[ch] for ch in text if not ch.isspace()]
    except KeyError as exc:
        raise ValueError(f"Sinha alphabet එකට අයිති නැති අකුරක්: {exc}") from exc
    if len(symbols) % 4:
        raise ValueError("අකුරු ගණන වැරදියි")
    out = bytearray()
    for i in range(0, len(symbols), 4):
        a, b, c, d = symbols[i:i + 4]
        out += ((a << 18) | (b << 12) | (c << 6) | d).to_bytes(3, "big")
    return bytes(out)


def _group(text: str, size: int) -> str:
    return " ".join(text[i:i + size] for i in range(0, len(text), size)) if size else text


def generate_key(group: int = 11) -> str:
    """Generate a 256-bit key encoded as 44 Sinhala letters."""
    key = os.urandom(32)
    return _group(_to_letters(key + xof(key, 1, 4)), group)


def _ct_eq(a: bytes | bytearray, b: bytes | bytearray) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _parse_key(text: str) -> bytes:
    raw = _from_letters(text)
    if len(raw) != 33 or not _ct_eq(raw[32:], xof(raw[:32], 1, 4)):
        raise ValueError("Key එක වැරදියි (checksum mismatch)")
    return raw[:32]

"""GF(2^8) arithmetic with irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)."""

from __future__ import annotations

_EXP: list[int]
_LOG: list[int]
_EXP, _LOG = [0] * 510, [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i], _LOG[_x] = _x, _i
    _x <<= 1
    if _x & 256:
        _x ^= 0x11D
for _i in range(255, 510):
    _EXP[_i] = _EXP[_i - 255]


def gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8)."""
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def ginv(a: int) -> int:
    """Multiplicative inverse in GF(2^8), with ginv(0) == 0."""
    return 0 if a == 0 else _EXP[255 - _LOG[a]]

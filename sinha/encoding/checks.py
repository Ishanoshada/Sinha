"""Single-symbol error detection and correction over GF(2^6) for Sinhala letters."""

from __future__ import annotations

from .codec import ALPHABET, _INDEX

_EXP6: list[int]
_LOG6: list[int]
_EXP6, _LOG6 = [0] * 126, [0] * 64
_x = 1
for _i in range(63):
    _EXP6[_i], _LOG6[_x] = _x, _i
    _x <<= 1
    if _x & 64:
        _x ^= 0x43
for _i in range(63, 126):
    _EXP6[_i] = _EXP6[_i - 63]


def _gm(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP6[_LOG6[a] + _LOG6[b]]


def _symbols(text: str) -> list[int]:
    try:
        return [_INDEX[char] for char in text if not char.isspace()]
    except KeyError as exc:
        raise ValueError(f"Sinha alphabet එකට අයිති නැති අකුරක්: {exc}") from exc


def _parity(symbols: list[int]) -> tuple[int, int]:
    p0 = p1 = 0
    for i, value in enumerate(symbols):
        p0 ^= value
        p1 ^= _gm(value, _EXP6[i % 63])
    return p0, p1


def check_letters(text: str) -> str:
    """Compute the 2-letter GF(2^6) check code for a Sinhala-alphabet string."""
    p0, p1 = _parity(_symbols(text))
    return ALPHABET[p0] + ALPHABET[p1]


def with_check(text: str) -> str:
    """Append the 2-letter GF(2^6) check code to ``text``."""
    return text + check_letters(text)


def verify_check(text: str) -> bool:
    """Return True if ``text`` has a valid 2-letter check suffix."""
    symbols = _symbols(text)
    return len(symbols) >= 2 and _parity(symbols[:-2]) == (symbols[-2], symbols[-1])


def correct_check(text: str) -> tuple[str, str]:
    """Return ``(fixed_text, status)`` for a single-symbol correction attempt."""
    symbols = _symbols(text)
    if len(symbols) < 3 or len(symbols) - 2 > 63:
        return text, "uncorrectable"
    data, (check0, check1) = symbols[:-2], (symbols[-2], symbols[-1])
    p0, p1 = _parity(data)
    syndrome0, syndrome1 = p0 ^ check0, p1 ^ check1
    if syndrome0 == 0 and syndrome1 == 0:
        return text, "ok"
    fixed = symbols[:]
    if syndrome1 == 0:
        fixed[-2] ^= syndrome0
        location = "check0"
    elif syndrome0 == 0:
        fixed[-1] ^= syndrome1
        location = "check1"
    else:
        index = (_LOG6[syndrome1] - _LOG6[syndrome0]) % 63
        if index >= len(data):
            return text, "uncorrectable"
        fixed[index] ^= syndrome0
        location = str(index)
    return "".join(ALPHABET[value] for value in fixed), f"corrected@{location}"

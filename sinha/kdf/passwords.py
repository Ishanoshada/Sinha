"""Password strength estimates and pronounceable passphrase generation."""

from __future__ import annotations

import math
import os
import re

_COMMON: tuple[str, ...] = (
    "password", "passw0rd", "qwerty", "letmein", "admin", "welcome", "login", "iloveyou",
    "monkey", "dragon", "master", "sinha", "sinhala", "ishan", "srilanka", "colombo",
    "kandy", "hello", "world", "secret", "krishto", "abc", "test", "user", "root",
    "troubador", "correct", "horse", "battery", "staple", "football", "cricket",
    "freedom", "whatever", "shadow", "sunshine", "princess",
    "1234", "0000", "1111", "2024", "2025", "2026", "love", "asdf", "zxcv",
)
_LEET = str.maketrans("013457@$!", "oleastasi")
_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
_CONS, _VOW = "bdghjklmnprstvyz", "aeiou"
_SYL = [consonant + vowel for consonant in _CONS for vowel in _VOW]
_SYL_BITS = math.log2(len(_SYL))


class WeakPasswordError(ValueError):
    """Raised when a password is below the package's configured strength floor."""


def _kbd_adjacent(a: str, b: str) -> bool:
    for row in _ROWS:
        if a in row and b in row and abs(row.index(a) - row.index(b)) == 1:
            return True
    return False


def estimate_entropy(password: str) -> float:
    """Estimate password entropy in bits using a conservative heuristic."""
    if not password:
        return 0.0
    flat = re.sub(r"[\s\-]", "", password.lower())
    if len(flat) >= 6 and len(flat) % 2 == 0 and re.fullmatch(
        f"(?:[{_CONS}][{_VOW}])+", flat
    ):
        syllables = [flat[i:i + 2] for i in range(0, len(flat), 2)]
        distinct = len(set(syllables))
        return distinct * _SYL_BITS + (len(syllables) - distinct) * 0.5
    low = password.lower().translate(_LEET)
    bits = 0.0
    for word in sorted(_COMMON, key=len, reverse=True):
        while word in low:
            low = low.replace(word, "\x00" * len(word), 1)
            bits += 7
    pool = 0
    pool += 26 if any("a" <= c <= "z" for c in password) else 0
    pool += 26 if any("A" <= c <= "Z" for c in password) else 0
    pool += 10 if any(c.isdigit() and c.isascii() for c in password) else 0
    pool += 33 if any(c.isascii() and not c.isalnum() for c in password) else 0
    pool += 64 if any(ord(c) > 127 for c in password) else 0
    base = math.log2(max(pool, 2))
    seen = set()
    for i, char in enumerate(password):
        if low[i] == "\x00":
            continue
        bits_per_char = base
        previous = password[i - 1].lower() if i else ""
        lowered = char.lower()
        if i and lowered == previous:
            bits_per_char = 0.3
        elif i and (abs(ord(lowered) - ord(previous)) == 1 or _kbd_adjacent(lowered, previous)):
            bits_per_char = 1.5
        elif char in seen:
            bits_per_char = base * 0.5
        seen.add(char)
        bits += bits_per_char
    return bits


def crack_time(bits: float, guesses_per_sec: float) -> str:
    """Format expected brute-force crack time for ``bits`` at ``guesses_per_sec``."""
    seconds = 2 ** max(bits - 1, 0) / guesses_per_sec
    for unit, size in (("years", 31557600), ("days", 86400),
                       ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            amount = seconds / size
            return f"{amount:,.3g} {unit}" if amount < 1e12 else f"{amount:.1e} {unit}"
    return f"{seconds:.3g} seconds"


def _rand_below(n: int) -> int:
    limit = 256 - 256 % n
    while True:
        byte = os.urandom(1)[0]
        if byte < limit:
            return byte % n


def generate_passphrase(bits: int = 128, per_word: int = 3) -> str:
    """Generate a pronounceable passphrase with at least ``bits`` of entropy."""
    count = math.ceil(bits / _SYL_BITS)
    syllables = [_SYL[_rand_below(len(_SYL))] for _ in range(count)]
    return " ".join(
        "".join(syllables[i:i + per_word]) for i in range(0, len(syllables), per_word)
    )

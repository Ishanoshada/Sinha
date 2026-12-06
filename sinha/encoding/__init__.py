"""Sinhala 6-bit encoding, key formatting, and error-correcting check codes."""

from __future__ import annotations

from .checks import check_letters, correct_check, verify_check, with_check
from .codec import ALPHABET, _ct_eq, _from_letters, _group, _parse_key, _to_letters, generate_key

__all__: list[str] = [
    "ALPHABET",
    "check_letters",
    "correct_check",
    "generate_key",
    "verify_check",
    "with_check",
]

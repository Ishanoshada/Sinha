"""Segment codec and strict JSON helpers.

Two wire encodings share one token grammar (``seg.seg.seg[.seg]``):

* ``"sinhala"`` - 6-bit Sinhala letters (the native Sinha alphabet).  Each
  segment carries a 1-byte pad counter so arbitrary byte lengths round-trip.
* ``"b64"`` - unpadded base64url, for ASCII-only transports such as HTTP
  headers, cookies and URLs.

Decoding is *strict and canonical*: exactly one string maps to each byte
sequence, which removes a whole class of token-malleability tricks.
"""

from __future__ import annotations

import base64
import json
import string
from typing import Any

import binascii

from ..encoding import ALPHABET
from ..encoding.codec import _INDEX
from .errors import DecodeError, JWTError

ENCODINGS: tuple[str, str] = ("sinhala", "b64")

# Sinha letters are 6-bit symbols in big-endian order, i.e. exactly standard
# base64 digits.  Mapping letter <-> base64 char lets C code (b64encode /
# str.translate) do the work: same bytes on the wire, ~20x faster.
_STD64 = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
_TO_LETTERS = {ord(b): a for a, b in zip(ALPHABET, _STD64)}
_FROM_LETTERS = {ord(a): b for a, b in zip(ALPHABET, _STD64)}


def _bytes_to_letters(data: bytes) -> str:
    """``len(data)`` must be a multiple of 3 (no padding exists in this alphabet)."""
    return base64.b64encode(data).decode("ascii").translate(_TO_LETTERS)


def _letters_to_bytes(text: str) -> bytes:
    if len(text) % 4:
        raise DecodeError("invalid Sinhala segment length")
    try:
        # validate=True rejects anything outside the 64 mapped letters
        # (whitespace, ASCII, other scripts); non-ASCII leftovers raise ValueError.
        return base64.b64decode(text.translate(_FROM_LETTERS), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecodeError("invalid Sinhala segment") from exc
_B64_CHARS = frozenset(string.ascii_letters + string.digits + "-_")


def check_encoding(name: str) -> str:
    if name not in ENCODINGS:
        raise ValueError(f"encoding must be one of {ENCODINGS}, got {name!r}")
    return name


def detect_encoding(token: str) -> str:
    """Infer the wire encoding from the first character of a token."""
    if not token:
        raise DecodeError("empty token")
    first = token[0]
    if first in _INDEX:
        return "sinhala"
    if first in _B64_CHARS:
        return "b64"
    raise DecodeError("token does not start with a Sinha or base64url character")


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def seg_encode(data: bytes, encoding: str, *, exact: bool = False) -> str:
    """Encode one segment.  ``exact`` requires ``len(data) % 3 == 0``.

    ``exact`` segments carry no pad counter in Sinhala mode (used where the
    length is fixed by construction, e.g. MAC tags and padded ciphertext).
    """
    if encoding == "b64":
        return _b64e(data)
    if exact:
        if len(data) % 3:
            raise ValueError("exact segment length must be a multiple of 3")
        return _bytes_to_letters(data)
    pad = (-(1 + len(data))) % 3
    return _bytes_to_letters(bytes([pad]) + data + b"\x00" * pad)


def seg_decode(segment: str, encoding: str, *, exact: bool = False) -> bytes:
    """Strictly decode one segment; raise :class:`DecodeError` on anything odd."""
    if encoding == "b64":
        if not _B64_CHARS.issuperset(segment) or len(segment) % 4 == 1:
            raise DecodeError("invalid base64url segment")
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        if _b64e(raw) != segment:
            raise DecodeError("non-canonical base64url segment")
        return raw
    if not segment:
        raise DecodeError("empty Sinhala segment")
    raw = _letters_to_bytes(segment)
    if exact:
        return raw
    pad = raw[0]
    if pad > 2 or len(raw) < 1 + pad or (pad and any(raw[-pad:])):
        raise DecodeError("invalid Sinhala segment padding")
    return raw[1:len(raw) - pad]


def _no_constant(name: str) -> Any:
    raise ValueError(f"non-finite JSON number {name} is not allowed")


def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def json_dumps(obj: Any) -> bytes:
    """Compact, UTF-8, NaN-free JSON."""
    try:
        return json.dumps(
            obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise JWTError(f"claims are not JSON serialisable: {exc}") from exc


def json_loads_object(raw: bytes, what: str) -> dict[str, Any]:
    """Parse a JSON *object*, rejecting duplicate keys, NaN/Infinity, non-UTF-8."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dupes,
            parse_constant=_no_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise DecodeError(f"{what} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise DecodeError(f"{what} must be a JSON object")
    return value

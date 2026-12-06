"""Authenticated encryption API, wire-format helpers, and SinhaCipher facade."""

from __future__ import annotations

from .aead import LABEL, MIN_BITS, MIN_PAYLOAD, _ad, _check_cost, _padme, _payload_len, _secret, _wrap
from .api import SinhaCipher, decrypt, encrypt

__all__: list[str] = [
    "LABEL",
    "MIN_BITS",
    "MIN_PAYLOAD",
    "SinhaCipher",
    "decrypt",
    "encrypt",
]

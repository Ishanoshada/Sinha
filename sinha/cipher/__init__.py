"""Authenticated encryption API, wire-format helpers, and SinhaCipher facade."""

from .aead import LABEL, MIN_BITS, MIN_PAYLOAD, _ad, _check_cost, _padme, _payload_len, _secret, _wrap
from .api import SinhaCipher, decrypt, encrypt

__all__ = [
    "LABEL",
    "MIN_BITS",
    "MIN_PAYLOAD",
    "SinhaCipher",
    "decrypt",
    "encrypt",
]

"""Constants and error type for SinhaRSA (public-key add-on)."""

from __future__ import annotations

# Sponge domains. Existing package domains: 4 key checksum, 5/6/7 KDF, 8 hash, 9 MAC, 10 roll.
D_LABEL: int
D_MASK: int
D_MSG: int
D_PSS: int
D_KEYCHK: int
D_LABEL, D_MASK, D_MSG, D_PSS, D_KEYCHK = 11, 12, 13, 14, 15

HLEN: int = 32                 # hash output used by OAEP / PSS (bytes)
SALT_LEN: int = 32             # PSS salt (bytes)
E: int = 65537                 # public exponent
MIN_BITS: int = 2048           # default floor for generate_keypair()
HARD_MIN_BITS: int = 1024      # absolute floor, even with unsafe_small=True
WIRE: bytes = b"SINHA-PK1"     # wire-format label for hybrid ciphertexts


class SinhaRSAError(ValueError):
    """Single, uniform error for every decrypt/verify failure (no oracle)."""

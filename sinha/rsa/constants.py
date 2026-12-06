"""Constants and error type for SinhaRSA (public-key add-on)."""

# Sponge domains. Existing package domains: 4 key checksum, 5/6/7 KDF, 8 hash, 9 MAC, 10 roll.
D_LABEL, D_MASK, D_MSG, D_PSS, D_KEYCHK = 11, 12, 13, 14, 15

HLEN = 32                 # hash output used by OAEP / PSS (bytes)
SALT_LEN = 32             # PSS salt (bytes)
E = 65537                 # public exponent
MIN_BITS = 2048           # default floor for generate_keypair()
HARD_MIN_BITS = 1024      # absolute floor, even with unsafe_small=True
WIRE = b"SINHA-PK1"       # wire-format label for hybrid ciphertexts


class SinhaRSAError(ValueError):
    """Single, uniform error for every decrypt/verify failure (no oracle)."""

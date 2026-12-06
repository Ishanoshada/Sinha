"""SinhaRSA: RSA-OAEP hybrid encryption and RSA-PSS signatures over the Sinha sponge.

Research prototype. Custom composition, no independent review, and Python big-int
arithmetic is not constant-time. Use a vetted library for real secrets.
"""

from __future__ import annotations

from .constants import MIN_BITS, SinhaRSAError
from .hybrid import decrypt_pk, encrypt_pk
from .keys import (
    SCRYPT_AVAILABLE,
    PrivateKey,
    PublicKey,
    export_private,
    export_public,
    generate_keypair,
    import_private,
    import_public,
    key_fingerprint,
)
from .pss import sign, verify

__all__: list[str] = [
    "MIN_BITS",
    "SCRYPT_AVAILABLE",
    "PrivateKey",
    "PublicKey",
    "SinhaRSAError",
    "decrypt_pk",
    "encrypt_pk",
    "export_private",
    "export_public",
    "generate_keypair",
    "import_private",
    "import_public",
    "key_fingerprint",
    "sign",
    "verify",
]

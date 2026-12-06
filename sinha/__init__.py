"""Sinha v1.2.0 experimental cryptographic toolkit.

This package is a research prototype and has not received independent
cryptanalysis. Use a standard, reviewed cryptographic library for real secrets.
"""

from __future__ import annotations

from .cipher import (
    LABEL,
    MIN_BITS,
    MIN_PAYLOAD,
    SinhaCipher,
    _ad,
    _check_cost,
    _padme,
    _payload_len,
    _secret,
    _wrap,
    decrypt,
    encrypt,
)
from .core import (
    M64,
    MDS,
    RATE,
    ROUNDS,
    SBOX,
    T0,
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    TAG_LEN,
    _RC,
    _bytes,
    _p,
    _xor_into,
    ginv,
    gmul,
    perm,
    xof,
)
from .encoding import (
    ALPHABET,
    _ct_eq,
    _from_letters,
    _group,
    _parse_key,
    _to_letters,
    check_letters,
    correct_check,
    generate_key,
    verify_check,
    with_check,
)
from .hashing import (
    DOM_HASH,
    DOM_MAC,
    DOM_ROLL,
    HASH_LETTERS,
    P61,
    SinhaHash,
    SinhaRoll,
    _letters,
    fingerprint,
    mac_verify,
    sinha_hash,
    sinha_mac,
)
from .kdf import (
    MAX_LOGN,
    MAX_PASSES,
    MIN_LOGN,
    WeakPasswordError,
    calibrate,
    crack_time,
    derive_key,
    estimate_entropy,
    generate_passphrase,
)
from .rsa import (
    PrivateKey,
    PublicKey,
    SinhaRSAError,
    decrypt_pk,
    encrypt_pk,
    export_private,
    export_public,
    generate_keypair,
    import_private,
    import_public,
    key_fingerprint,
    sign,
    verify,
)

from . import jwt  # noqa: E402  (Sinhala-JWT)

__version__: str = "1.2.0"

__all__: list[str] = [
    "ALPHABET", "DOM_HASH", "DOM_MAC", "DOM_ROLL", "HASH_LETTERS", "LABEL",
    "M64", "MAX_LOGN", "MAX_PASSES", "MDS", "MIN_BITS", "MIN_LOGN",
    "MIN_PAYLOAD", "P61", "RATE", "ROUNDS", "SBOX", "SinhaCipher", "SinhaHash",
    "SinhaRoll", "TAG_LEN", "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7",
    "WeakPasswordError", "calibrate", "check_letters", "correct_check",
    "crack_time", "decrypt", "derive_key", "encrypt", "estimate_entropy",
    "fingerprint", "generate_key", "generate_passphrase", "ginv", "gmul",
    "mac_verify", "perm", "sinha_hash", "sinha_mac", "verify_check",
    "with_check", "xof",
    # Sinhala-JWT subpackage
    "jwt",
    # public-key (sinha.rsa)
    "PrivateKey", "PublicKey", "SinhaRSAError", "decrypt_pk", "encrypt_pk",
    "export_private", "export_public", "generate_keypair", "import_private",
    "import_public", "key_fingerprint", "sign", "verify",
]

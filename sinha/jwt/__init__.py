"""Sinhala-JWT: zero-dependency JSON Web Tokens built on Sinha's MAC and AEAD.

Quick start::

    from sinha.jwt import SinhaKey, encode, decode

    key = SinhaKey.generate()
    token = encode({"role": "admin"}, key, subject="user-42", expires_in="15m")
    claims = decode(token, key)

    secret = encode({"ssn": "..."}, key, mode="encrypt")      # opaque
    nested = encode({"x": 1}, key, mode="nested")             # sign + encrypt
    ascii_ = encode({"x": 1}, key, encoding="b64")            # HTTP-header safe

EXPERIMENTAL: Sinha has had no independent cryptanalysis.
"""

from __future__ import annotations

from .claims import parse_duration, validate_claims
from .errors import (
    DecodeError,
    DecryptionError,
    ExpiredTokenError,
    ImmatureTokenError,
    InvalidAudienceError,
    InvalidClaimError,
    InvalidIssuerError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidSubjectError,
    InvalidTokenError,
    JWTError,
    MissingClaimError,
    ReplayError,
    RevokedTokenError,
    UnknownKeyIdError,
    UnsupportedAlgorithmError,
)
from .issuer import SinhaJWT, TokenPair
from .keys import KeyRing, SinhaKey, generate_key
from .revocation import RevocationList
from .tokens import (
    DEFAULT_ALG,
    MAC_ALGS,
    Token,
    build_claims,
    decode,
    decode_complete,
    decrypt,
    encode,
    encrypt,
    extract_bearer,
    inspect_unverified,
    recode,
    sign,
    token_type,
    verify_signature,
)

__all__: list[str] = [
    "DEFAULT_ALG", "DecodeError", "DecryptionError", "ExpiredTokenError",
    "ImmatureTokenError", "InvalidAudienceError", "InvalidClaimError",
    "InvalidIssuerError", "InvalidKeyError", "InvalidSignatureError",
    "InvalidSubjectError", "InvalidTokenError", "JWTError", "KeyRing",
    "MAC_ALGS", "MissingClaimError", "ReplayError", "RevocationList",
    "RevokedTokenError", "SinhaJWT", "SinhaKey", "Token", "TokenPair",
    "UnknownKeyIdError", "UnsupportedAlgorithmError", "build_claims", "decode", "decode_complete",
    "decrypt", "encode", "encrypt", "extract_bearer", "generate_key", "inspect_unverified",
    "parse_duration", "recode", "sign", "token_type", "validate_claims", "verify_signature",
]

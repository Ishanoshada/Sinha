"""Exception hierarchy for Sinhala-JWT.

Every error derives from :class:`JWTError`, which itself derives from
``ValueError`` so the existing ``sinha`` CLI error handling keeps working.
"""

from __future__ import annotations


class JWTError(ValueError):
    """Base class for all Sinhala-JWT errors."""


class InvalidKeyError(JWTError):
    """A key is malformed, too weak, or could not be resolved."""


class InvalidTokenError(JWTError):
    """The token cannot be trusted."""


class DecodeError(InvalidTokenError):
    """The token is structurally malformed (segments, encoding, JSON)."""


class UnknownKeyIdError(InvalidTokenError):
    """Header ``kid`` does not match any trusted key."""


class UnsupportedAlgorithmError(InvalidTokenError):
    """Token header names an algorithm/type that is not accepted."""


class InvalidSignatureError(InvalidTokenError):
    """MAC verification failed."""


class DecryptionError(InvalidTokenError):
    """AEAD authentication/decryption failed."""


class InvalidClaimError(InvalidTokenError):
    """A registered claim is malformed or fails validation."""


class MissingClaimError(InvalidClaimError):
    """A required claim is absent."""


class ExpiredTokenError(InvalidClaimError):
    """``exp`` has passed (or ``max_age`` exceeded)."""


class ImmatureTokenError(InvalidClaimError):
    """``nbf`` / ``iat`` lies in the future."""


class InvalidIssuerError(InvalidClaimError):
    """``iss`` mismatch."""


class InvalidAudienceError(InvalidClaimError):
    """``aud`` mismatch."""


class InvalidSubjectError(InvalidClaimError):
    """``sub`` mismatch."""


class RevokedTokenError(InvalidTokenError):
    """The token (or its family) was revoked."""


class ReplayError(RevokedTokenError):
    """A one-time token was presented again."""

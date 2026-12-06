"""Registered-claim handling: durations and validation (RFC 7519 §4.1 style)."""

from __future__ import annotations

import math
import re
from datetime import timedelta
from typing import Any, Iterable, Mapping

from .errors import (
    ExpiredTokenError,
    ImmatureTokenError,
    InvalidAudienceError,
    InvalidClaimError,
    InvalidIssuerError,
    InvalidSubjectError,
    MissingClaimError,
)

_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_PART = re.compile(r"(\d+(?:\.\d+)?)([smhdw]?)")


def parse_duration(value: int | float | str | timedelta) -> float:
    """Seconds from ``900``, ``"15m"``, ``"1h30m"``, ``"7d"`` or ``timedelta``."""
    if isinstance(value, bool):
        raise TypeError("duration must not be a bool")
    if isinstance(value, timedelta):
        seconds = value.total_seconds()
    elif isinstance(value, (int, float)):
        seconds = float(value)
    elif isinstance(value, str):
        text = value.strip().lower().replace(" ", "")
        if not text or _PART.sub("", text):
            raise ValueError(f"invalid duration {value!r}")
        seconds = sum(float(n) * _UNITS.get(u or "s", 1) for n, u in _PART.findall(text))
    else:
        raise TypeError(f"unsupported duration type {type(value).__name__}")
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("duration must be a finite, non-negative number")
    return seconds


def _number(claims: Mapping[str, Any], name: str) -> float | None:
    if name not in claims:
        return None
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise InvalidClaimError(f"claim {name!r} must be a finite NumericDate")
    return float(value)


def _expect_str(claims: Mapping[str, Any], name: str) -> str | None:
    if name not in claims:
        return None
    value = claims[name]
    if not isinstance(value, str):
        raise InvalidClaimError(f"claim {name!r} must be a string")
    return value


def validate_claims(
    claims: Mapping[str, Any],
    *,
    now: float,
    leeway: float = 0.0,
    issuer: str | Iterable[str] | None = None,
    audience: str | Iterable[str] | None = None,
    subject: str | None = None,
    required: Iterable[str] = (),
    max_age: float | None = None,
    require_exp: bool = False,
) -> None:
    """Raise a specific :class:`InvalidClaimError` subclass if ``claims`` fail."""
    needed = set(required)
    if require_exp:
        needed.add("exp")
    for name in sorted(needed):
        if name not in claims:
            raise MissingClaimError(f"missing required claim {name!r}")

    exp, nbf, iat = _number(claims, "exp"), _number(claims, "nbf"), _number(claims, "iat")
    if exp is not None and now - leeway >= exp:
        raise ExpiredTokenError("token has expired")
    if nbf is not None and now + leeway < nbf:
        raise ImmatureTokenError("token is not valid yet (nbf)")
    if iat is not None and now + leeway < iat:
        raise ImmatureTokenError("token was issued in the future (iat)")
    if max_age is not None:
        if iat is None:
            raise MissingClaimError("max_age check requires an 'iat' claim")
        if now - leeway > iat + max_age:
            raise ExpiredTokenError("token is older than max_age")

    iss = _expect_str(claims, "iss")
    _expect_str(claims, "jti")
    sub = _expect_str(claims, "sub")
    if issuer is not None:
        allowed = {issuer} if isinstance(issuer, str) else set(issuer)
        if iss is None:
            raise MissingClaimError("missing required claim 'iss'")
        if iss not in allowed:
            raise InvalidIssuerError("unexpected issuer")
    if subject is not None:
        if sub is None:
            raise MissingClaimError("missing required claim 'sub'")
        if sub != subject:
            raise InvalidSubjectError("unexpected subject")

    if "aud" in claims:
        aud = claims["aud"]
        if isinstance(aud, str):
            aud_set = {aud}
        elif isinstance(aud, list) and all(isinstance(a, str) for a in aud):
            aud_set = set(aud)
        else:
            raise InvalidClaimError("claim 'aud' must be a string or list of strings")
        if audience is None:
            raise InvalidAudienceError("token has an audience but none was expected")
        wanted = {audience} if isinstance(audience, str) else set(audience)
        if not aud_set & wanted:
            raise InvalidAudienceError("unexpected audience")
    elif audience is not None:
        raise MissingClaimError("missing required claim 'aud'")

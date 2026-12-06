"""High-level issuer: access/refresh pairs, rotation, reuse detection."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from ..encoding import _to_letters
from .claims import parse_duration
from .errors import ExpiredTokenError, InvalidClaimError, ReplayError, RevokedTokenError
from .keys import KeyLike, KeyRing, coerce_key
from .revocation import RevocationList
from .tokens import (
    DEFAULT_ALG,
    Token,
    decode_complete,
    encode,
    inspect_unverified,
)


@dataclass(frozen=True)
class TokenPair:
    access: str
    refresh: str
    family: str
    access_expires_at: int
    refresh_expires_at: int


class SinhaJWT:
    """Configure once, then ``issue`` / ``verify`` / ``refresh`` / ``revoke``.

    >>> jwt = SinhaJWT(SinhaKey.generate(), issuer="my-api", audience="web")
    >>> pair = jwt.issue_pair("user-42", {"role": "admin"})
    >>> jwt.verify(pair.access)["sub"]
    'user-42'
    """

    def __init__(
        self,
        key: KeyLike,
        *,
        encryption_key: KeyLike | None = None,
        mode: str = "sign",
        issuer: str | None = None,
        audience: str | None = None,
        leeway: Any = 0,
        access_ttl: Any = "15m",
        refresh_ttl: Any = "7d",
        family_ttl: Any = "30d",
        algorithm: str = DEFAULT_ALG,
        encoding: str = "sinhala",
        revocations: RevocationList | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        coerce_key(key)  # fail fast on a bad key
        self.key = key
        self.encryption_key = encryption_key
        self.mode = mode
        self.issuer = issuer
        self.audience = audience
        self.leeway = leeway
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.family_ttl = family_ttl  # absolute session lifetime; rotation cannot extend it
        self.algorithm = algorithm
        self.encoding = encoding
        self.clock = clock
        self.revocations = revocations if revocations is not None else RevocationList(clock=clock)

    # -- issue --------------------------------------------------------------
    def issue(
        self,
        subject: str | None = None,
        claims: Mapping[str, Any] | None = None,
        *,
        ttl: Any = None,
        audience: str | list[str] | None = None,
        token_use: str | None = None,
        not_before: Any = None,
        jti: bool | str = True,
        headers: Mapping[str, Any] | None = None,
    ) -> str:
        body = dict(claims or {})
        if token_use is not None:
            body.setdefault("use", token_use)
        return encode(
            body,
            self.key,
            mode=self.mode,
            encryption_key=self.encryption_key,
            expires_in=self.access_ttl if ttl is None else ttl,
            not_before=not_before,
            issuer=self.issuer,
            audience=audience if audience is not None else self.audience,
            subject=subject,
            jti=jti,
            headers=headers,
            alg=self.algorithm,
            encoding=self.encoding,
            now=self.clock(),
        )

    def issue_pair(
        self,
        subject: str,
        claims: Mapping[str, Any] | None = None,
        *,
        family: str | None = None,
        family_start: float | None = None,
    ) -> TokenPair:
        fam = family or _to_letters(os.urandom(12))
        now = int(self.clock())
        base = dict(claims or {})
        base["fam"] = fam
        base["fiat"] = int(family_start if family_start is not None else now)
        access = self.issue(subject, base, ttl=self.access_ttl, token_use="access")
        refresh = self.issue(subject, base, ttl=self.refresh_ttl, token_use="refresh")
        return TokenPair(
            access, refresh, fam,
            now + int(parse_duration(self.access_ttl)),
            now + int(parse_duration(self.refresh_ttl)),
        )

    # -- verify -------------------------------------------------------------
    def verify_complete(
        self,
        token: str,
        *,
        audience: str | Iterable[str] | None = None,
        subject: str | None = None,
        token_use: str | None = None,
        required: Iterable[str] = (),
        max_age: Any = None,
        once: bool = False,
        check_revocation: bool = True,
        accept: Iterable[str] | None = None,
    ) -> Token:
        kwargs: dict[str, Any] = {}
        if accept is not None:
            kwargs["accept"] = accept
        else:
            kwargs["accept"] = {"sign": ("signed",), "encrypt": ("encrypted",),
                                "nested": ("nested",)}.get(self.mode, ("signed", "encrypted", "nested"))
        tok = decode_complete(
            token,
            self.key,
            encryption_key=self.encryption_key,
            issuer=self.issuer,
            audience=audience if audience is not None else self.audience,
            subject=subject,
            required=tuple(required) + ("jti",) if once else tuple(required),
            leeway=self.leeway,
            max_age=max_age,
            now=self.clock(),
            revocations=self.revocations if check_revocation else None,
            **kwargs,
        )
        if once and check_revocation:
            fam = tok.claims.get("fam")
            if isinstance(fam, str) and self.revocations.is_revoked(fam):
                raise RevokedTokenError("token has been revoked")
        use = tok.claims.get("use")
        if token_use is None:
            if use == "refresh":  # a refresh token must never authorise API calls
                raise InvalidClaimError("refresh tokens cannot be used here")
        elif token_use != "any" and use != token_use:
            raise InvalidClaimError(f"token is not a {token_use!r} token")
        if once:
            exp = tok.claims.get("exp")
            if not self.revocations.consume("once:" + tok.claims["jti"], float(exp) if isinstance(exp, (int, float)) else None):
                raise ReplayError("one-time token was already used")
        return tok

    def verify(self, token: str, **kwargs: Any) -> dict[str, Any]:
        return self.verify_complete(token, **kwargs).claims

    # -- revoke / refresh ---------------------------------------------------
    def revoke(self, token_or_jti: str, *, family: bool = False) -> None:
        """Revoke a token (verified first) by ``jti``, or its whole family."""
        if "." in token_or_jti:
            claims = self.verify_complete(token_or_jti, token_use="any", check_revocation=False).claims
            ident = claims.get("fam" if family else "jti")
            if not isinstance(ident, str):
                raise InvalidClaimError("token has no jti/fam to revoke")
            if family:
                self.revocations.revoke(ident, self._family_until(claims))
            else:
                exp = claims.get("exp")
                self.revocations.revoke(ident, float(exp) if isinstance(exp, (int, float)) else None)
        else:
            self.revocations.revoke(token_or_jti)

    def revoke_family(self, family: str) -> None:
        """Revoke every token of a family (kept until the family lifetime is over)."""
        self.revocations.revoke(family, self.clock() + parse_duration(self.family_ttl)
                                + parse_duration(self.refresh_ttl) + parse_duration(self.leeway))

    def _family_until(self, claims: Mapping[str, Any]) -> float | None:
        """When a family revocation may be forgotten: after *every* token of it expired.

        (Using one token's own ``exp`` would let newer rotated tokens come back to life.)
        """
        fiat = claims.get("fiat")
        if isinstance(fiat, bool) or not isinstance(fiat, (int, float)):
            return None  # unknown start: keep forever
        return (float(fiat) + parse_duration(self.family_ttl) + parse_duration(self.refresh_ttl)
                + parse_duration(self.access_ttl) + parse_duration(self.leeway))

    def refresh(self, refresh_token: str, claims: Mapping[str, Any] | None = None) -> TokenPair:
        """Rotate: consume the refresh token, return a fresh pair in the same family.

        Presenting an already-used refresh token is treated as theft: the
        whole family is revoked and :class:`ReplayError` is raised.
        """
        tok = self.verify_complete(refresh_token, token_use="refresh", check_revocation=False)
        c = tok.claims
        jti, fam, sub = c.get("jti"), c.get("fam"), c.get("sub")
        if not isinstance(jti, str) or not isinstance(fam, str) or not isinstance(sub, str):
            raise InvalidClaimError("refresh token lacks jti/fam/sub")
        if self.revocations.is_revoked(fam):
            raise RevokedTokenError("token family has been revoked")
        fiat = c.get("fiat")
        if isinstance(fiat, bool) or not isinstance(fiat, (int, float)):
            raise InvalidClaimError("refresh token lacks 'fiat'")
        if self.clock() - fiat >= parse_duration(self.family_ttl):
            raise ExpiredTokenError("session lifetime exceeded; log in again")
        exp = c.get("exp")
        until = float(exp) if isinstance(exp, (int, float)) else None
        if not self.revocations.consume(jti, until):
            self.revocations.revoke(fam, self._family_until(c))
            raise ReplayError("refresh token reuse detected; family revoked")
        carry = {k: v for k, v in c.items()
                 if k not in ("iat", "exp", "nbf", "iss", "aud", "sub", "jti", "use", "fam", "fiat")}
        carry.update(claims or {})
        return self.issue_pair(sub, carry, family=fam, family_start=fiat)

    @staticmethod
    def peek(token: str) -> dict[str, Any]:
        """Unverified header/claims (debugging only)."""
        return inspect_unverified(token)

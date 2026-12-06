"""Sinhala-JWT core: signed (SJWT), encrypted (SJWE) and nested tokens.

Wire formats (``.`` separated; every segment uses the chosen encoding)::

    signed     SJWT   header . payload . mac
    encrypted  SJWE   header . nonce . ciphertext . tag
    nested     SJWE whose plaintext is a complete SJWT (header ``cty = "SJWT"``)

* **MAC**   - Sinha sponge MAC (domain 9) keyed with the key's *mac sub-key*,
  over ``label || alg || 0x00 || len(header) || header || payload`` where
  header/payload are the *decoded* bytes.  Decoding is canonical (one text per
  byte string), so this is equivalent to signing the text but ~3x less data in
  Sinhala mode, and a token can be re-encoded (:func:`recode`) without re-signing.
* **AEAD**  - Sinha duplex AEAD (``_wrap``) keyed with the *enc sub-key*; the raw
  header bytes are bound as associated data, and the plaintext is framed with a
  length prefix and Padme-bucketed so length leaks only coarsely.

EXPERIMENTAL: Sinha has had no independent cryptanalysis.  Do not protect
real secrets with it.
"""

from __future__ import annotations

import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from ..cipher.aead import _payload_len, _wrap
from ..encoding import _to_letters
from .claims import parse_duration, validate_claims
from .codec import (
    check_encoding,
    detect_encoding,
    json_dumps,
    json_loads_object,
    seg_decode,
    seg_encode,
)
from .errors import (
    DecodeError,
    DecryptionError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidTokenError,
    RevokedTokenError,
    UnsupportedAlgorithmError,
)
from .keys import KeyLike, coerce_key, resolve_keys

TYP_SIGNED = "SJWT"
TYP_ENCRYPTED = "SJWE"
ENC_ALG = "SAEAD"
#: MAC algorithms -> tag length in Sinhala letters (4 letters = 3 bytes).
MAC_ALGS: dict[str, int] = {"SMAC144": 24, "SMAC240": 40}
DEFAULT_ALG = "SMAC144"
MAX_TOKEN_SIZE = 64 * 1024
MAX_HEADER_SIZE = 4 * 1024
_RESERVED = frozenset({"alg", "typ", "enc", "kid", "cty"})
_MAC_LABEL = b"SINHA-JWT-v1\x00"
_AD_LABEL = b"SINHA-JWE-v1\x00"


@dataclass(frozen=True)
class Token:
    """Result of :func:`decode_complete`."""

    kind: str  # "signed" | "encrypted" | "nested"
    header: dict[str, Any]
    claims: dict[str, Any]
    inner_header: dict[str, Any] | None = None
    key_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _clock(now: float | None) -> float:
    return time.time() if now is None else float(now)


def _build_header(base: dict[str, Any], key, headers: Mapping[str, Any] | None) -> dict[str, Any]:
    if headers:
        bad = _RESERVED.intersection(headers)
        if bad:
            raise ValueError(f"custom headers may not set reserved names: {sorted(bad)}")
        extra = dict(headers)
    else:
        extra = {}
    if key.kid is not None:
        base["kid"] = key.kid
    base.update(extra)
    return base


def _payload_bytes(payload: Mapping[str, Any] | bytes | str) -> bytes:
    if isinstance(payload, Mapping):
        return json_dumps(dict(payload))
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return bytes(payload)


def _mac(key, alg: str, header_raw: bytes, payload_raw: bytes) -> bytes:
    """Tag over canonical raw bytes using the key's cached keyed-sponge state."""
    h = key.mac_prefix(_MAC_LABEL + alg.encode("ascii") + b"\x00").copy()
    h.update(struct.pack(">I", len(header_raw)))
    h.update(header_raw)
    h.update(payload_raw)
    return h.digest(3 * MAC_ALGS[alg] // 4)


def _split(token: str, count: int | tuple[int, ...], max_size: int) -> tuple[str, list[str]]:
    if not isinstance(token, str):
        raise DecodeError("token must be a str")
    if len(token) > max_size:
        raise DecodeError("token exceeds maximum size")
    enc = detect_encoding(token)
    parts = token.split(".")
    counts = (count,) if isinstance(count, int) else count
    if len(parts) not in counts:
        raise DecodeError(f"expected {' or '.join(map(str, counts))} segments, got {len(parts)}")
    if any(not p for p in parts):
        raise DecodeError("empty token segment")
    return enc, parts


def _parse_header(seg: str, enc: str) -> dict[str, Any]:
    return _parse_header_raw(seg_decode(seg, enc))


def _parse_header_raw(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_HEADER_SIZE:
        raise DecodeError("header too large")
    header = json_loads_object(raw, "header")
    if "crit" in header:  # RFC 7515 §4.1.11: unknown critical extensions must be rejected
        raise UnsupportedAlgorithmError("critical header extensions are not supported")
    return header


def _names(value: Iterable[str] | str) -> set[str]:
    """Accept ``"signed"`` as well as ``("signed",)`` (a bare str must not become a char set)."""
    return {value} if isinstance(value, str) else set(value)


def extract_bearer(header_value: str | None) -> str:
    """Strictly pull the token out of an ``Authorization: Bearer <token>`` value.

    Use ``encoding="b64"`` tokens for HTTP: Sinhala letters are not valid in headers.
    """
    if not isinstance(header_value, str):
        raise DecodeError("missing Authorization header")
    parts = header_value.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise DecodeError("malformed Authorization header")
    return parts[1]


def token_type(token: str) -> str:
    """``"signed"`` (3 segments) or ``"encrypted"`` (4) without any crypto."""
    count = token.count(".") + 1
    if count == 3:
        return "signed"
    if count == 4:
        return "encrypted"
    raise DecodeError("not a Sinhala-JWT (segment count)")


# --------------------------------------------------------------------------
# signed tokens
# --------------------------------------------------------------------------
def sign(
    payload: Mapping[str, Any] | bytes | str,
    key: KeyLike,
    *,
    alg: str = DEFAULT_ALG,
    headers: Mapping[str, Any] | None = None,
    encoding: str = "sinhala",
    _cty: str | None = None,
) -> str:
    """Create a signed token ``header.payload.mac`` (payload is *readable*)."""
    if alg not in MAC_ALGS:
        raise UnsupportedAlgorithmError(f"unknown MAC algorithm {alg!r}")
    check_encoding(encoding)
    k = coerce_key(key)
    if not _payload_bytes(payload):
        raise ValueError("payload must not be empty")
    header = _build_header({"alg": alg, "typ": TYP_SIGNED}, k, headers)
    if _cty:
        header["cty"] = _cty
    header_raw, payload_raw = json_dumps(header), _payload_bytes(payload)
    tag = _mac(k, alg, header_raw, payload_raw)
    return ".".join((
        seg_encode(header_raw, encoding),
        seg_encode(payload_raw, encoding),
        seg_encode(tag, encoding, exact=True),
    ))


def verify_signature(
    token: str,
    key: KeyLike,
    *,
    algorithms: Iterable[str] = tuple(MAC_ALGS),
    max_size: int = MAX_TOKEN_SIZE,
) -> tuple[dict[str, Any], bytes]:
    """Verify the MAC of a signed token and return ``(header, payload_bytes)``."""
    enc, (h, p, t) = _split(token, 3, max_size)
    header_raw = seg_decode(h, enc)
    header = _parse_header_raw(header_raw)
    if header.get("typ") != TYP_SIGNED:
        raise UnsupportedAlgorithmError("not a signed Sinhala-JWT (typ)")
    alg = header.get("alg")
    allowed = _names(algorithms)
    if not isinstance(alg, str) or alg not in MAC_ALGS or alg not in allowed:
        raise UnsupportedAlgorithmError("algorithm not accepted")
    tag = seg_decode(t, enc, exact=True)
    if len(tag) != 3 * MAC_ALGS[alg] // 4:
        raise InvalidSignatureError("bad tag length")
    payload_raw = seg_decode(p, enc)
    ok = False
    for candidate in resolve_keys(key, header):
        ok |= hmac.compare_digest(_mac(candidate, alg, header_raw, payload_raw), tag)
    if not ok:
        raise InvalidSignatureError("signature verification failed")
    return header, payload_raw


# --------------------------------------------------------------------------
# encrypted tokens
# --------------------------------------------------------------------------
def encrypt(
    payload: Mapping[str, Any] | bytes | str,
    key: KeyLike,
    *,
    headers: Mapping[str, Any] | None = None,
    encoding: str = "sinhala",
    _cty: str | None = None,
) -> str:
    """Create an encrypted token ``header.nonce.ciphertext.tag`` (payload is *secret*)."""
    check_encoding(encoding)
    k = coerce_key(key)
    header = _build_header({"alg": "dir", "enc": ENC_ALG, "typ": TYP_ENCRYPTED}, k, headers)
    if _cty:
        header["cty"] = _cty
    header_raw = json_dumps(header)
    data = _payload_bytes(payload)
    framed = struct.pack(">I", len(data)) + data
    framed += b"\x00" * (_payload_len(len(data)) - len(framed))
    nonce = os.urandom(16)
    ct, tag = _wrap(k.enc_key, nonce, _AD_LABEL + header_raw, framed, False)
    return ".".join((
        seg_encode(header_raw, encoding), seg_encode(nonce, encoding),
        seg_encode(ct, encoding, exact=True), seg_encode(tag, encoding),
    ))


def decrypt(
    token: str,
    key: KeyLike,
    *,
    max_size: int = MAX_TOKEN_SIZE,
) -> tuple[dict[str, Any], bytes]:
    """Authenticate+decrypt an encrypted token; return ``(header, plaintext)``."""
    enc, (h, n, c, t) = _split(token, 4, max_size)
    header_raw = seg_decode(h, enc)
    header = _parse_header_raw(header_raw)
    if header.get("typ") != TYP_ENCRYPTED or header.get("enc") != ENC_ALG or header.get("alg") != "dir":
        raise UnsupportedAlgorithmError("not an encrypted Sinhala-JWT (typ/enc/alg)")
    nonce, ct, tag = seg_decode(n, enc), seg_decode(c, enc, exact=True), seg_decode(t, enc)
    if len(nonce) != 16 or len(tag) != 16 or len(ct) < 64 or len(ct) % 3:
        raise DecodeError("bad nonce/tag/ciphertext length")
    ad = _AD_LABEL + header_raw
    result: bytes | None = None
    ok = False
    for candidate in resolve_keys(key, header):
        plain, expect = _wrap(candidate.enc_key, nonce, ad, ct, True)
        if hmac.compare_digest(tag, expect):
            ok, result = True, plain
            break
    if not ok or result is None:
        raise DecryptionError("decryption failed (wrong key or tampered token)")
    (size,) = struct.unpack(">I", result[:4])
    if 4 + size > len(result) or any(result[4 + size:]) or len(ct) != _payload_len(size):
        raise DecryptionError("malformed plaintext frame")
    return header, result[4:4 + size]


# --------------------------------------------------------------------------
# high-level API
# --------------------------------------------------------------------------
def _new_jti() -> str:
    return _to_letters(os.urandom(12))  # 96 bits -> 16 Sinhala letters


def build_claims(
    claims: Mapping[str, Any] | None,
    *,
    expires_in: Any = 3600,
    not_before: Any = None,
    issued_at: bool = True,
    issuer: str | None = None,
    audience: str | list[str] | None = None,
    subject: str | None = None,
    jti: bool | str = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Merge registered claims into ``claims`` (explicit entries always win)."""
    out = dict(claims or {})
    t = _clock(now)
    if issued_at:
        out.setdefault("iat", int(t))
    if expires_in is not None:
        out.setdefault("exp", int(t + parse_duration(expires_in)))
    if not_before is not None:
        out.setdefault("nbf", int(t + parse_duration(not_before)))
    if issuer is not None:
        out.setdefault("iss", issuer)
    if audience is not None:
        out.setdefault("aud", audience)
    if subject is not None:
        out.setdefault("sub", subject)
    if jti:
        out.setdefault("jti", jti if isinstance(jti, str) else _new_jti())
    return out


def encode(
    claims: Mapping[str, Any] | None,
    key: KeyLike,
    *,
    mode: str = "sign",
    encryption_key: KeyLike | None = None,
    expires_in: Any = 3600,
    not_before: Any = None,
    issued_at: bool = True,
    issuer: str | None = None,
    audience: str | list[str] | None = None,
    subject: str | None = None,
    jti: bool | str = False,
    headers: Mapping[str, Any] | None = None,
    alg: str = DEFAULT_ALG,
    encoding: str = "sinhala",
    now: float | None = None,
) -> str:
    """Issue a token.

    ``mode`` is ``"sign"`` (readable + MAC), ``"encrypt"`` (AEAD, opaque) or
    ``"nested"`` (sign, then encrypt with ``encryption_key`` or ``key``).
    ``expires_in`` defaults to one hour; pass ``None`` for a non-expiring token
    (which :func:`decode` rejects unless ``require_exp=False``).
    """
    if mode not in ("sign", "encrypt", "nested"):
        raise ValueError("mode must be 'sign', 'encrypt' or 'nested'")
    body = build_claims(
        claims, expires_in=expires_in, not_before=not_before, issued_at=issued_at,
        issuer=issuer, audience=audience, subject=subject, jti=jti, now=now,
    )
    if mode == "sign":
        return sign(body, key, alg=alg, headers=headers, encoding=encoding)
    if mode == "encrypt":
        return encrypt(body, key, headers=headers, encoding=encoding)
    inner = sign(body, key, alg=alg, encoding="b64")  # ASCII inside the AEAD blob: no 3x UTF-8 bloat
    return encrypt(inner, encryption_key if encryption_key is not None else key,
                   headers=headers, encoding=encoding, _cty=TYP_SIGNED)


def decode_complete(
    token: str,
    key: KeyLike,
    *,
    encryption_key: KeyLike | None = None,
    accept: Iterable[str] = ("signed", "encrypted", "nested"),
    algorithms: Iterable[str] = tuple(MAC_ALGS),
    issuer: str | Iterable[str] | None = None,
    audience: str | Iterable[str] | None = None,
    subject: str | None = None,
    required: Iterable[str] = (),
    require_exp: bool = True,
    leeway: Any = 0,
    max_age: Any = None,
    now: float | None = None,
    revocations: Any = None,
    max_size: int = MAX_TOKEN_SIZE,
) -> Token:
    """Verify/decrypt ``token``, validate claims, return a :class:`Token`.

    Any failure raises a subclass of :class:`~sinha.jwt.errors.JWTError`; the
    caller never sees unauthenticated claims.
    """
    allowed = _names(accept)
    algorithms = _names(algorithms)
    kind_guess = token_type(token) if isinstance(token, str) else None
    if kind_guess is None:
        raise DecodeError("token must be a str")
    inner_header: dict[str, Any] | None = None

    if kind_guess == "signed":
        if "signed" not in allowed:
            raise UnsupportedAlgorithmError("signed tokens are not accepted here")
        header, raw = verify_signature(token, key, algorithms=algorithms, max_size=max_size)
        kind = "signed"
    else:
        if not allowed & {"encrypted", "nested"}:
            raise UnsupportedAlgorithmError("encrypted tokens are not accepted here")
        outer, plain = decrypt(token, encryption_key if encryption_key is not None else key, max_size=max_size)
        if outer.get("cty") == TYP_SIGNED:
            if "nested" not in allowed:
                raise UnsupportedAlgorithmError("nested tokens are not accepted here")
            try:
                inner_token = plain.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise DecodeError("nested token is not UTF-8") from exc
            inner_header, raw = verify_signature(inner_token, key, algorithms=algorithms, max_size=max_size)
            header, kind = outer, "nested"
        else:
            if "encrypted" not in allowed:
                raise UnsupportedAlgorithmError("encrypted-only tokens are not accepted here")
            header, raw, kind = outer, plain, "encrypted"

    claims = json_loads_object(raw, "claims")
    validate_claims(
        claims,
        now=_clock(now),
        leeway=parse_duration(leeway),
        issuer=issuer,
        audience=audience,
        subject=subject,
        required=required,
        max_age=None if max_age is None else parse_duration(max_age),
        require_exp=require_exp,
    )
    if revocations is not None:
        for ident in (claims.get("jti"), claims.get("fam")):
            if isinstance(ident, str) and revocations.is_revoked(ident):
                raise RevokedTokenError("token has been revoked")
    kid = (inner_header or header).get("kid")
    return Token(kind, header, claims, inner_header, kid if isinstance(kid, str) else None)


def decode(token: str, key: KeyLike, **kwargs: Any) -> dict[str, Any]:
    """Like :func:`decode_complete` but returns just the claims dict."""
    return decode_complete(token, key, **kwargs).claims


def inspect_unverified(token: str) -> dict[str, Any]:
    """Peek at the header (and, for *signed* tokens, claims) WITHOUT trusting them.

    Never base an authorisation decision on this.  Encrypted payloads are not
    exposed.
    """
    enc, parts = _split(token, (3, 4), MAX_TOKEN_SIZE)
    info: dict[str, Any] = {"encoding": enc, "header": _parse_header(parts[0], enc), "verified": False}
    if len(parts) == 3:
        try:
            info["claims"] = json_loads_object(seg_decode(parts[1], enc), "claims")
        except DecodeError:
            info["claims"] = None
    return info


def recode(token: str, encoding: str) -> str:
    """Re-encode a token as ``"sinhala"`` or ``"b64"`` *without any key*.

    The MAC/AEAD cover the canonical decoded bytes, so the cryptographic
    protection is unchanged: issue once, hand the ASCII form to HTTP clients.
    The input is decoded strictly; a forged token stays forged.
    """
    check_encoding(encoding)
    enc, parts = _split(token, (3, 4), MAX_TOKEN_SIZE)
    if enc == encoding:
        return token
    # signed: header, payload, tag(exact); encrypted: header, nonce, ciphertext(exact), tag
    exact = (False, False, True) if len(parts) == 3 else (False, False, True, False)
    raws = [seg_decode(p, enc, exact=e) for p, e in zip(parts, exact)]
    return ".".join(seg_encode(r, encoding, exact=e) for r, e in zip(raws, exact))

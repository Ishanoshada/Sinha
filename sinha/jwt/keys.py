"""Key objects and key rings (rotation) for Sinhala-JWT.

A :class:`SinhaKey` wraps one 256-bit *master* secret.  Two independent
sub-keys are derived from it with the Sinha sponge under distinct domains, so
the MAC key and the AEAD key are never the same bytes:

    mac_key = xof(master, 32, DOM_JWT_MAC)
    enc_key = xof(master, 32, DOM_JWT_ENC)
"""

from __future__ import annotations

import hmac
import os
import struct
import threading
from typing import Callable, Iterator, Union

from ..core import xof
from ..encoding import _parse_key, _group, _to_letters, generate_key as _generate_text_key
from ..hashing import DOM_MAC, SinhaHash, sinha_hash
from ..kdf import MIN_LOGN, derive_key
from .errors import InvalidKeyError, UnknownKeyIdError

DOM_JWT_MAC: int = 16
DOM_JWT_ENC: int = 17
DOM_JWT_EXPAND: int = 18
DOM_JWT_KID: int = 19
DOM_JWT_DERIVE: int = 20
MIN_RAW_KEY: int = 32


class SinhaKey:
    """One master secret plus an optional public key id (``kid``)."""

    __slots__ = ("_master", "kid", "_mac", "_enc", "_prefix")

    def __init__(self, master: bytes, kid: str | None = None) -> None:
        if not isinstance(master, (bytes, bytearray)) or len(master) != 32:
            raise InvalidKeyError("master secret must be exactly 32 bytes")
        if kid is not None and (not isinstance(kid, str) or not kid or "." in kid or len(kid) > 64):
            raise InvalidKeyError("kid must be a non-empty string without '.', max 64 chars")
        if len(set(master)) < 8:  # all-zero / repeated-pattern keys
            raise InvalidKeyError("key material has far too little entropy")
        self._master = bytes(master)
        self.kid = kid
        self._mac: bytes | None = None
        self._enc: bytes | None = None
        self._prefix: dict[bytes, SinhaHash] = {}

    # -- constructors -------------------------------------------------------
    @classmethod
    def generate(cls, kid: str | None = None) -> "SinhaKey":
        """Fresh random 256-bit key."""
        return cls(os.urandom(32), kid)

    @classmethod
    def from_sinha_key(cls, text: str, kid: str | None = None) -> "SinhaKey":
        """Parse a 44-letter Sinhala key produced by :func:`sinha.generate_key`."""
        try:
            return cls(_parse_key(text), kid)
        except InvalidKeyError:
            raise
        except ValueError as exc:
            raise InvalidKeyError(str(exc)) from exc

    @classmethod
    def from_bytes(cls, raw: bytes, kid: str | None = None) -> "SinhaKey":
        """Use ≥32 bytes of high-entropy material (expanded to 32 via the sponge)."""
        raw = bytes(raw)
        if len(raw) < MIN_RAW_KEY:
            raise InvalidKeyError(f"raw key material must be at least {MIN_RAW_KEY} bytes")
        if len(set(raw)) < 8:
            raise InvalidKeyError("key material has far too little entropy")
        return cls(raw if len(raw) == 32 else xof(raw, 32, DOM_JWT_EXPAND), kid)

    @classmethod
    def from_password(
        cls,
        password: str,
        salt: bytes,
        *,
        logn: int = MIN_LOGN,
        passes: int = 1,
        kid: str | None = None,
        unsafe_low_cost: bool = False,
    ) -> "SinhaKey":
        """Derive a key from a password with Sinha's memory-hard ROMix KDF."""
        if len(salt) < 16:
            raise InvalidKeyError("salt must be at least 16 bytes")
        if logn < (8 if unsafe_low_cost else MIN_LOGN):
            raise InvalidKeyError(
                f"KDF cost logn={logn} is below the safe minimum {MIN_LOGN} "
                "(unsafe_low_cost=True is for tests only)"
            )
        return cls(derive_key(password.encode("utf-8"), bytes(salt), logn, passes), kid)

    def derive(self, context: str | bytes, kid: str | None = None) -> "SinhaKey":
        """Application-bound sub-key (e.g. ``key.derive("billing-api")``).

        Tokens minted under one context never verify under another, so one
        master secret can safely serve several services.
        """
        ctx = context.encode("utf-8") if isinstance(context, str) else bytes(context)
        if not ctx:
            raise InvalidKeyError("context must not be empty")
        return SinhaKey(xof(struct.pack(">I", len(ctx)) + ctx + self._master, 32, DOM_JWT_DERIVE), kid)

    # -- derived material ---------------------------------------------------
    @property
    def mac_key(self) -> bytes:
        if self._mac is None:
            self._mac = xof(self._master, 32, DOM_JWT_MAC)
        return self._mac

    def mac_prefix(self, label: bytes) -> SinhaHash:
        """Keyed sponge-MAC state with ``label`` already absorbed (cached; ``copy()`` it).

        Equivalent to ``sinha_mac(mac_key, label || data)`` but the key schedule
        and the label are paid for once per key instead of once per token.
        """
        base = self._prefix.get(label)
        if base is None:
            base = SinhaHash(struct.pack(">I", len(self.mac_key)) + self.mac_key, domain=DOM_MAC, normalize=False)
            base.update(label)
            self._prefix[label] = base
        return base

    @property
    def enc_key(self) -> bytes:
        if self._enc is None:
            self._enc = xof(self._master, 32, DOM_JWT_ENC)
        return self._enc

    @property
    def fingerprint(self) -> str:
        """Public, non-reversible 8-letter id (safe to show/log)."""
        return sinha_hash(xof(self._master, 16, DOM_JWT_KID), 8)

    @property
    def key_id(self) -> str:
        return self.kid or self.fingerprint

    def to_sinha_key(self, group: int = 11) -> str:
        """Export as the standard 44-letter Sinhala key text (SECRET!)."""
        return _group(_to_letters(self._master + xof(self._master, 1, 4)), group)

    def __repr__(self) -> str:  # never leak secrets
        return f"SinhaKey(kid={self.kid!r}, fingerprint={self.fingerprint!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SinhaKey):
            return NotImplemented
        return hmac.compare_digest(self._master, other._master)

    __hash__ = None  # type: ignore[assignment]


class KeyRing:
    """A set of keys addressed by ``kid`` with one *primary* signing key.

    Rotation recipe: ``ring.add(new_key, primary=True)`` - old keys keep
    verifying until you ``ring.remove(old_kid)``.
    """

    def __init__(self, *keys: SinhaKey, primary: str | None = None) -> None:
        self._keys: dict[str, SinhaKey] = {}
        self._primary: str | None = None
        self._lock = threading.RLock()
        for key in keys:
            self.add(key)
        if primary is not None:
            self.set_primary(primary)

    def add(self, key: SinhaKey, *, primary: bool = False) -> str:
        key = coerce_key(key)
        kid = key.key_id
        with self._lock:
            if kid in self._keys and self._keys[kid] != key:
                raise InvalidKeyError(f"a different key already uses kid {kid!r}")
            self._keys[kid] = key
            if primary or self._primary is None:
                self._primary = kid
        return kid

    def remove(self, kid: str) -> None:
        with self._lock:
            if kid not in self._keys:
                raise KeyError(kid)
            if kid == self._primary and len(self._keys) > 1:
                raise InvalidKeyError("cannot remove the primary key; set another primary first")
            del self._keys[kid]
            if not self._keys:
                self._primary = None

    def set_primary(self, kid: str) -> None:
        with self._lock:
            if kid not in self._keys:
                raise KeyError(kid)
            self._primary = kid

    @property
    def primary(self) -> SinhaKey:
        with self._lock:
            if self._primary is None:
                raise InvalidKeyError("key ring is empty")
            return self._keys[self._primary]

    def get(self, kid: str) -> SinhaKey | None:
        with self._lock:
            return self._keys.get(kid)

    def all(self) -> list[SinhaKey]:
        with self._lock:
            ordered = [self._keys[self._primary]] if self._primary else []
            ordered += [k for kid, k in self._keys.items() if kid != self._primary]
            return ordered

    def __len__(self) -> int:
        return len(self._keys)

    def __iter__(self) -> Iterator[SinhaKey]:
        return iter(self.all())

    def __contains__(self, kid: object) -> bool:
        return kid in self._keys

    def __repr__(self) -> str:
        return f"KeyRing(kids={list(self._keys)!r}, primary={self._primary!r})"


KeyLike = Union[SinhaKey, KeyRing, str, bytes, bytearray, Callable[[dict], SinhaKey]]


def coerce_key(key: object) -> SinhaKey:
    """Turn a user-supplied key into one :class:`SinhaKey` (signing/encrypting)."""
    if isinstance(key, SinhaKey):
        return key
    if isinstance(key, KeyRing):
        return key.primary
    if isinstance(key, str):
        return SinhaKey.from_sinha_key(key)
    if isinstance(key, (bytes, bytearray)):
        return SinhaKey.from_bytes(bytes(key))
    raise InvalidKeyError(f"unsupported key type {type(key).__name__}")


def resolve_keys(key: object, header: dict) -> list[SinhaKey]:
    """Candidate verification keys for a parsed header (kid-aware)."""
    if callable(key) and not isinstance(key, (SinhaKey, KeyRing)):
        return [coerce_key(key(header))]
    if isinstance(key, KeyRing):
        kid = header.get("kid")
        if kid is not None:
            found = key.get(kid) if isinstance(kid, str) else None
            if found is None:
                raise UnknownKeyIdError("token key id is not trusted")
            return [found]
        return key.all()
    return [coerce_key(key)]


def generate_key(kid: str | None = None) -> SinhaKey:
    """Alias for :meth:`SinhaKey.generate`."""
    return SinhaKey.generate(kid)


__all__ = [
    "DOM_JWT_DERIVE", "DOM_JWT_ENC", "DOM_JWT_EXPAND", "DOM_JWT_KID", "DOM_JWT_MAC",
    "KeyLike", "KeyRing", "SinhaKey", "coerce_key", "generate_key", "resolve_keys",
]

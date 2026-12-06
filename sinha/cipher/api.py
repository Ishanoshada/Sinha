"""Public authenticated encryption functions and SinhaCipher class."""

from __future__ import annotations

import os
import struct
from typing import Literal, overload

from ..core import TAG_LEN
from ..encoding import _ct_eq, _from_letters, _group, _to_letters
from ..kdf import MIN_LOGN
from .aead import MIN_PAYLOAD, _ad, _check_cost, _payload_len, _secret, _wrap


def encrypt(
    plaintext: bytes | bytearray | memoryview | str,
    password: str | None = None,
    *,
    key: str | None = None,
    logn: int = MIN_LOGN,
    passes: int = 1,
    group: int = 8,
    allow_weak: bool = False,
    unsafe_low_cost: bool = False,
) -> str:
    """Encrypt text or bytes, returning a grouped Sinhala-letter ciphertext."""
    _check_cost(password, logn, passes, unsafe_low_cost)
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    salt, nonce = os.urandom(16), os.urandom(16)
    secret = _secret(password, key, salt, logn, passes, True, allow_weak)
    payload = struct.pack(">I", len(data)) + data
    payload += b"\x00" * (_payload_len(len(data)) - len(payload))
    ciphertext, tag = _wrap(
        secret, nonce, _ad(password, key, logn, passes, salt, nonce), payload, False
    )
    return _group(_to_letters(salt + nonce + ciphertext + tag), group)


@overload
def decrypt(
    text: str,
    password: str | None = None,
    *,
    key: str | None = None,
    logn: int = MIN_LOGN,
    passes: int = 1,
    as_str: Literal[True] = True,
    unsafe_low_cost: bool = False,
) -> str: ...


@overload
def decrypt(
    text: str,
    password: str | None = None,
    *,
    key: str | None = None,
    logn: int = MIN_LOGN,
    passes: int = 1,
    as_str: Literal[False],
    unsafe_low_cost: bool = False,
) -> bytes: ...


@overload
def decrypt(
    text: str,
    password: str | None = None,
    *,
    key: str | None = None,
    logn: int = MIN_LOGN,
    passes: int = 1,
    as_str: bool = True,
    unsafe_low_cost: bool = False,
) -> str | bytes: ...


def decrypt(
    text: str,
    password: str | None = None,
    *,
    key: str | None = None,
    logn: int = MIN_LOGN,
    passes: int = 1,
    as_str: bool = True,
    unsafe_low_cost: bool = False,
) -> str | bytes:
    """Authenticate and decrypt a Sinhala-letter ciphertext."""
    _check_cost(password, logn, passes, unsafe_low_cost)
    raw = _from_letters(text)
    if len(raw) < 48 + MIN_PAYLOAD:
        raise ValueError("Sinha ciphertext එකක් නොවේ (දිග)")
    salt, nonce, ciphertext, tag = raw[:16], raw[16:32], raw[32:-TAG_LEN], raw[-TAG_LEN:]
    secret = _secret(password, key, salt, logn, passes, False, True)
    payload, expected_tag = _wrap(
        secret, nonce, _ad(password, key, logn, passes, salt, nonce), ciphertext, True
    )
    if not _ct_eq(tag, expected_tag):
        raise ValueError(
            "Decryption fail - password/key/cost වැරදියි හෝ data වෙනස් කර ඇත"
        )
    (size,) = struct.unpack(">I", payload[:4])
    if (
        4 + size > len(payload)
        or any(payload[4 + size:])
        or len(raw) != 48 + _payload_len(size)
    ):
        raise ValueError("Decryption fail - payload format වැරදියි")
    plaintext = payload[4:4 + size]
    return plaintext.decode("utf-8") if as_str else plaintext


class SinhaCipher:
    """Convenience object that reuses the same password/key configuration."""

    __slots__ = ("password", "key", "logn", "passes", "allow_weak", "unsafe_low_cost")

    def __init__(
        self,
        password: str | None = None,
        *,
        key: str | None = None,
        logn: int = MIN_LOGN,
        passes: int = 1,
        allow_weak: bool = False,
        unsafe_low_cost: bool = False,
    ) -> None:
        self.password = password
        self.key = key
        self.logn = logn
        self.passes = passes
        self.allow_weak = allow_weak
        self.unsafe_low_cost = unsafe_low_cost

    def encrypt(self, plaintext: bytes | bytearray | memoryview | str, *, group: int = 8) -> str:
        return encrypt(
            plaintext,
            self.password,
            key=self.key,
            logn=self.logn,
            passes=self.passes,
            group=group,
            allow_weak=self.allow_weak,
            unsafe_low_cost=self.unsafe_low_cost,
        )

    @overload
    def decrypt(self, ciphertext: str, *, as_str: Literal[True] = True) -> str: ...

    @overload
    def decrypt(self, ciphertext: str, *, as_str: Literal[False]) -> bytes: ...

    @overload
    def decrypt(self, ciphertext: str, *, as_str: bool = True) -> str | bytes: ...

    def decrypt(self, ciphertext: str, *, as_str: bool = True) -> str | bytes:
        return decrypt(
            ciphertext,
            self.password,
            key=self.key,
            logn=self.logn,
            passes=self.passes,
            as_str=as_str,
            unsafe_low_cost=self.unsafe_low_cost,
        )

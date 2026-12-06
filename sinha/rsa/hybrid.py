"""Hybrid public-key encryption: RSA-OAEP(session key) || nonce || Sinha AEAD || tag."""

from __future__ import annotations

import os
import struct
from typing import Literal, overload

from ..cipher import MIN_PAYLOAD, _padme, _wrap
from ..core import TAG_LEN
from ..encoding import _ct_eq, _from_letters, _group, _to_letters
from .constants import WIRE, SinhaRSAError
from .keys import PrivateKey, PublicKey
from .oaep import rsa_decrypt_key, rsa_encrypt_key


def _pk_payload_len(plaintext_length: int, key_size: int) -> int:
    payload = max(MIN_PAYLOAD, _padme(4 + plaintext_length))
    return payload + (-(key_size + 16 + payload + TAG_LEN) % 3)      # total divisible by 3


def encrypt_pk(
    plaintext: bytes | bytearray | memoryview | str,
    public: PublicKey,
    *,
    group: int = 8,
) -> str:
    """Encrypt text/bytes to ``public``; only the matching private key can decrypt."""
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    session_key, nonce = os.urandom(32), os.urandom(16)
    wrapped = rsa_encrypt_key(public, session_key, WIRE)
    payload = struct.pack(">I", len(data)) + data
    payload += b"\x00" * (_pk_payload_len(len(data), public.size) - len(payload))
    ciphertext, tag = _wrap(session_key, nonce, WIRE + wrapped + nonce, payload, False)
    return _group(_to_letters(wrapped + nonce + ciphertext + tag), group)


@overload
def decrypt_pk(text: str, private: PrivateKey, *, as_str: Literal[True] = True) -> str: ...


@overload
def decrypt_pk(text: str, private: PrivateKey, *, as_str: Literal[False]) -> bytes: ...


@overload
def decrypt_pk(text: str, private: PrivateKey, *, as_str: bool = True) -> str | bytes: ...


def decrypt_pk(text: str, private: PrivateKey, *, as_str: bool = True) -> str | bytes:
    """Authenticate and decrypt; every failure raises the same :class:`SinhaRSAError`."""
    size = private.public.size
    try:
        raw = _from_letters(text)
    except ValueError:
        raise SinhaRSAError("Decryption fail") from None
    if len(raw) < size + 16 + MIN_PAYLOAD + TAG_LEN:
        raise SinhaRSAError("Decryption fail")
    wrapped, nonce = raw[:size], raw[size:size + 16]
    ciphertext, tag = raw[size + 16:-TAG_LEN], raw[-TAG_LEN:]
    session_key = rsa_decrypt_key(private, wrapped, WIRE)
    bad = session_key is None or len(session_key) != 32
    if bad:
        session_key = os.urandom(32)          # same failure path as a bad tag
    payload, expected = _wrap(session_key, nonce, WIRE + wrapped + nonce, ciphertext, True)
    if bad or not _ct_eq(tag, expected):
        raise SinhaRSAError("Decryption fail")
    (length,) = struct.unpack(">I", payload[:4])
    if (4 + length > len(payload) or any(payload[4 + length:])
            or len(raw) != size + 16 + _pk_payload_len(length, size) + TAG_LEN):
        raise SinhaRSAError("Decryption fail")
    plaintext = payload[4:4 + length]
    return plaintext.decode("utf-8") if as_str else plaintext

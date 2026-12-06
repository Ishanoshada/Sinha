"""Duplex AEAD wrap, Padme length bucketing, and key/password secret helpers."""

from __future__ import annotations

import struct

from ..core import RATE, _p, _xor_into, xof
from ..encoding import _parse_key
from ..kdf import MAX_LOGN, MAX_PASSES, MIN_LOGN, WeakPasswordError, derive_key, estimate_entropy

LABEL: bytes = b"SINHA3.1"
MIN_BITS: int = 64
MIN_PAYLOAD: int = 64
_IV: bytes = b"SINHA-WRAP-v2\x00\x00\x00"


def _wrap(key: bytes, nonce: bytes, ad: bytes, data: bytes, decrypt: bool) -> tuple[bytes, bytes]:
    state = bytearray(nonce + key + _IV)
    _p(state)
    _xor_into(state, 32, key)
    ad = ad + b"\x80"
    ad += b"\x00" * (-len(ad) % RATE)
    for i in range(0, len(ad), RATE):
        _xor_into(state, 0, ad[i:i + RATE])
        _p(state)
    state[63] ^= 1
    out = bytearray()
    full = len(data) - len(data) % RATE
    frm = int.from_bytes
    for i in range(0, full, RATE):
        block = data[i:i + RATE]
        encrypted = (frm(block, "little") ^ frm(state[:RATE], "little")).to_bytes(RATE, "little")
        out += encrypted
        state[:RATE] = block if decrypt else encrypted
        _p(state)
    tail = data[full:]
    size = len(tail)
    if size:
        encrypted = (frm(tail, "little") ^ frm(state[:size], "little")).to_bytes(size, "little")
    else:
        encrypted = b""
    out += encrypted
    state[:size] = tail if decrypt else encrypted
    state[size] ^= 0x80
    _xor_into(state, 16, key)
    _p(state)
    tag = (frm(state[48:64], "little") ^ frm(key[16:32], "little")).to_bytes(16, "little")
    return bytes(out), tag


def _padme(length: int) -> int:
    if length < 2:
        return length
    exponent = length.bit_length() - 1
    significant = exponent.bit_length()
    mask = (1 << (exponent - significant)) - 1
    return (length + mask) & ~mask


def _payload_len(plaintext_length: int) -> int:
    payload = max(MIN_PAYLOAD, _padme(4 + plaintext_length))
    return payload + (-payload % 3)


def _check_cost(password: str | None, logn: int, passes: int, unsafe_low_cost: bool) -> None:
    if password is None:
        return
    minimum = 8 if unsafe_low_cost else MIN_LOGN
    if not (minimum <= logn <= MAX_LOGN and 1 <= passes <= MAX_PASSES):
        raise ValueError(
            f"KDF cost පරාසයෙන් පිටත: logn {minimum}..{MAX_LOGN}, passes 1..{MAX_PASSES} "
            "(floor සඳහා unsafe_low_cost=True tests වලට පමණි)"
        )


def _secret(
    password: str | None,
    key: str | None,
    salt: bytes,
    logn: int,
    passes: int,
    enforce: bool,
    allow_weak: bool,
) -> bytes:
    if password is None and key is None:
        raise ValueError("password හෝ key (හෝ දෙකම) දෙන්න")
    keyfile = _parse_key(key) if key is not None else None
    if password is None:
        assert keyfile is not None
        return keyfile
    if keyfile is None and enforce and not allow_weak:
        bits = estimate_entropy(password)
        if bits < MIN_BITS:
            raise WeakPasswordError(
                f"Password එක දුර්වලයි (≈{bits:.0f} bits < {MIN_BITS}). "
                "generate_passphrase() හෝ key mode / dual mode (key= ද දෙන්න)."
            )
    derived = derive_key(password.encode("utf-8"), salt, logn, passes)
    return derived if keyfile is None else xof(derived + keyfile, 32, 7)


def _ad(
    password: str | None,
    key: str | None,
    logn: int,
    passes: int,
    salt: bytes,
    nonce: bytes,
) -> bytes:
    mode = (password is not None) + 2 * (key is not None)
    cost_log, cost_passes = (logn, passes) if password is not None else (0, 0)
    return LABEL + bytes([mode, cost_log, cost_passes]) + salt + nonce

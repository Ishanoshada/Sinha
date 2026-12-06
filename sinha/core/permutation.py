"""SinhaPerm 512-bit wide-trail SPN: S-box, Cauchy MDS matrix, and T-tables."""

from __future__ import annotations

import struct

from .constants import ROUNDS
from .gf import _EXP, ginv, gmul

_BASE, _C = 0xCB, 0x9D


def _rotl8(v: int, k: int) -> int:
    return ((v << k) | (v >> (8 - k))) & 255


def _bit_parity(v: int) -> int:
    return bin(v).count("1") & 1


SBOX: list[int] = [
    sum(_bit_parity(_rotl8(_BASE, i) & ginv(x)) << i for i in range(8)) ^ _C
    for x in range(256)
]
assert sorted(SBOX) == list(range(256))
assert all(SBOX[x] != x and SBOX[x] != x ^ 255 for x in range(256))

MDS: list[list[int]] = [[ginv(i ^ (8 + j)) for j in range(8)] for i in range(8)]
_T: list[list[int]] = [
    [
        sum(gmul(MDS[i][r], SBOX[x]) << (8 * i) for i in range(8))
        for x in range(256)
    ]
    for r in range(8)
]
T0, T1, T2, T3, T4, T5, T6, T7 = _T
_RC: list[list[int]] = [
    [
        sum(
            (
                SBOX[(67 * r + 31 * i + 8 * c + 1) & 255]
                ^ _EXP[(r * 64 + 8 * c + i) % 255]
            )
            << (8 * i)
            for i in range(8)
        )
        for c in range(8)
    ]
    for r in range(ROUNDS)
]


def perm(cols: list[int]) -> list[int]:
    """Apply the 12-round 512-bit permutation to eight 64-bit columns."""
    for rc in _RC:
        c0, c1, c2, c3, c4, c5, c6, c7 = cols
        cols = [
            T0[c0 & 255] ^ T1[(c1 >> 8) & 255] ^ T2[(c2 >> 16) & 255] ^ T3[(c3 >> 24) & 255]
            ^ T4[(c4 >> 32) & 255] ^ T5[(c5 >> 40) & 255] ^ T6[(c6 >> 48) & 255] ^ T7[c7 >> 56] ^ rc[0],
            T0[c1 & 255] ^ T1[(c2 >> 8) & 255] ^ T2[(c3 >> 16) & 255] ^ T3[(c4 >> 24) & 255]
            ^ T4[(c5 >> 32) & 255] ^ T5[(c6 >> 40) & 255] ^ T6[(c7 >> 48) & 255] ^ T7[c0 >> 56] ^ rc[1],
            T0[c2 & 255] ^ T1[(c3 >> 8) & 255] ^ T2[(c4 >> 16) & 255] ^ T3[(c5 >> 24) & 255]
            ^ T4[(c6 >> 32) & 255] ^ T5[(c7 >> 40) & 255] ^ T6[(c0 >> 48) & 255] ^ T7[c1 >> 56] ^ rc[2],
            T0[c3 & 255] ^ T1[(c4 >> 8) & 255] ^ T2[(c5 >> 16) & 255] ^ T3[(c6 >> 24) & 255]
            ^ T4[(c7 >> 32) & 255] ^ T5[(c0 >> 40) & 255] ^ T6[(c1 >> 48) & 255] ^ T7[c2 >> 56] ^ rc[3],
            T0[c4 & 255] ^ T1[(c5 >> 8) & 255] ^ T2[(c6 >> 16) & 255] ^ T3[(c7 >> 24) & 255]
            ^ T4[(c0 >> 32) & 255] ^ T5[(c1 >> 40) & 255] ^ T6[(c2 >> 48) & 255] ^ T7[c3 >> 56] ^ rc[4],
            T0[c5 & 255] ^ T1[(c6 >> 8) & 255] ^ T2[(c7 >> 16) & 255] ^ T3[(c0 >> 24) & 255]
            ^ T4[(c1 >> 32) & 255] ^ T5[(c2 >> 40) & 255] ^ T6[(c3 >> 48) & 255] ^ T7[c4 >> 56] ^ rc[5],
            T0[c6 & 255] ^ T1[(c7 >> 8) & 255] ^ T2[(c0 >> 16) & 255] ^ T3[(c1 >> 24) & 255]
            ^ T4[(c2 >> 32) & 255] ^ T5[(c3 >> 40) & 255] ^ T6[(c4 >> 48) & 255] ^ T7[c5 >> 56] ^ rc[6],
            T0[c7 & 255] ^ T1[(c0 >> 8) & 255] ^ T2[(c1 >> 16) & 255] ^ T3[(c2 >> 24) & 255]
            ^ T4[(c3 >> 32) & 255] ^ T5[(c4 >> 40) & 255] ^ T6[(c5 >> 48) & 255] ^ T7[c6 >> 56] ^ rc[7],
        ]
    return cols


def _p(state: bytearray) -> None:
    state[:] = struct.pack("<8Q", *perm(list(struct.unpack("<8Q", state))))


def _xor_into(state: bytearray, offset: int, data: bytes | bytearray | memoryview) -> None:
    for i, byte in enumerate(data):
        state[offset + i] ^= byte

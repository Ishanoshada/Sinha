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


def perm_reference(cols: list[int]) -> list[int]:
    """Readable reference implementation (shift/mask form); the tests compare against it."""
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


_pack8 = struct.Struct("<8Q").pack
_unpack8 = struct.Struct("<8Q").unpack


def _perm_bytes(
    b: bytes,
    _T0: list[int] = T0, _T1: list[int] = T1, _T2: list[int] = T2, _T3: list[int] = T3,
    _T4: list[int] = T4, _T5: list[int] = T5, _T6: list[int] = T6, _T7: list[int] = T7,
    _RC: list[list[int]] = _RC, _pack=_pack8,
) -> bytes:
    """Apply the 12-round permutation to a 64-byte little-endian state.

    Same function as :func:`perm_reference`, restructured for speed: the state
    is kept as bytes so each T-table index is a plain ``b[k]`` (no shift/mask),
    tables are bound as locals, and the 8 output columns are written unrolled.
    (Column ``k`` XORs ``T_i[byte i of column (k+i) mod 8]`` over i = 0..7.)
    """
    for rc in _RC:
        b = _pack(
        _T0[b[0]] ^ _T1[b[9]] ^ _T2[b[18]] ^ _T3[b[27]] ^ _T4[b[36]] ^ _T5[b[45]] ^ _T6[b[54]] ^ _T7[b[63]] ^ rc[0],
        _T0[b[8]] ^ _T1[b[17]] ^ _T2[b[26]] ^ _T3[b[35]] ^ _T4[b[44]] ^ _T5[b[53]] ^ _T6[b[62]] ^ _T7[b[7]] ^ rc[1],
        _T0[b[16]] ^ _T1[b[25]] ^ _T2[b[34]] ^ _T3[b[43]] ^ _T4[b[52]] ^ _T5[b[61]] ^ _T6[b[6]] ^ _T7[b[15]] ^ rc[2],
        _T0[b[24]] ^ _T1[b[33]] ^ _T2[b[42]] ^ _T3[b[51]] ^ _T4[b[60]] ^ _T5[b[5]] ^ _T6[b[14]] ^ _T7[b[23]] ^ rc[3],
        _T0[b[32]] ^ _T1[b[41]] ^ _T2[b[50]] ^ _T3[b[59]] ^ _T4[b[4]] ^ _T5[b[13]] ^ _T6[b[22]] ^ _T7[b[31]] ^ rc[4],
        _T0[b[40]] ^ _T1[b[49]] ^ _T2[b[58]] ^ _T3[b[3]] ^ _T4[b[12]] ^ _T5[b[21]] ^ _T6[b[30]] ^ _T7[b[39]] ^ rc[5],
        _T0[b[48]] ^ _T1[b[57]] ^ _T2[b[2]] ^ _T3[b[11]] ^ _T4[b[20]] ^ _T5[b[29]] ^ _T6[b[38]] ^ _T7[b[47]] ^ rc[6],
        _T0[b[56]] ^ _T1[b[1]] ^ _T2[b[10]] ^ _T3[b[19]] ^ _T4[b[28]] ^ _T5[b[37]] ^ _T6[b[46]] ^ _T7[b[55]] ^ rc[7],
        )
    return b


def perm(cols: list[int]) -> list[int]:
    """Apply the 12-round 512-bit permutation to eight 64-bit columns."""
    return list(_unpack8(_perm_bytes(_pack8(*cols))))


def _p(state: bytearray) -> None:
    state[:] = _perm_bytes(bytes(state))


def _xor_into(state: bytearray, offset: int, data: bytes | bytearray | memoryview) -> None:
    n = len(data)
    if n:
        end = offset + n
        state[offset:end] = (
            int.from_bytes(state[offset:end], "little") ^ int.from_bytes(data, "little")
        ).to_bytes(n, "little")

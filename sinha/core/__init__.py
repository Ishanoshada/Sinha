"""Core mathematical primitives, permutation, and sponge XOF."""

from __future__ import annotations

from .constants import M64, RATE, ROUNDS, TAG_LEN
from .gf import _EXP, _LOG, ginv, gmul
from .permutation import MDS, SBOX, T0, T1, T2, T3, T4, T5, T6, T7, _RC, _p, _xor_into, perm
from .sponge import _bytes, xof

__all__: list[str] = [
    "M64",
    "MDS",
    "RATE",
    "ROUNDS",
    "SBOX",
    "T0",
    "T1",
    "T2",
    "T3",
    "T4",
    "T5",
    "T6",
    "T7",
    "TAG_LEN",
    "ginv",
    "gmul",
    "perm",
    "xof",
]

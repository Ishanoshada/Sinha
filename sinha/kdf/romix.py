"""Memory-hard key derivation (ROMix) over the Sinha permutation."""

import math
import struct
import time

from ..core import perm, xof

MIN_LOGN = 20
MAX_LOGN = 22
MAX_PASSES = 8


def derive_key(password, salt, logn, passes):
    """Derive a 32-byte key from ``password`` and ``salt`` using ROMix."""
    n = 1 << logn
    seed = xof(
        struct.pack(">I", len(password)) + password + salt + bytes([logn, passes]),
        64,
        5,
    )
    columns = list(struct.unpack("<8Q", seed))
    for _ in range(passes):
        memory = [None] * n
        for i in range(n):
            memory[i] = columns
            columns = perm(columns)
        for _ in range(n):
            block = memory[columns[0] & (n - 1)]
            columns = perm([a ^ b for a, b in zip(columns, block)])
    return xof(struct.pack("<8Q", *columns) + salt, 32, 6)


def calibrate(seconds=2.0):
    """Choose a KDF cost near the requested runtime for this machine."""
    state = [1, 2, 3, 4, 5, 6, 7, 8]
    started = time.perf_counter()
    for _ in range(1000):
        state = perm(state)
    rate = 1000 / (time.perf_counter() - started)
    budget = max(2, int(seconds * rate))
    logn = min(MAX_LOGN, max(MIN_LOGN, int(math.log2(budget / 2))))
    passes = min(MAX_PASSES, max(1, round(budget / (2 * (1 << logn)))))
    return logn, passes

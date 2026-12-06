"""Miller-Rabin primality testing and prime generation (os.urandom based)."""

from __future__ import annotations

import os

from .constants import E

_SMALL: list[int] = [
    p for p in range(3, 2000, 2)
    if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))
]


def gcd(a: int, b: int) -> int:
    """Greatest common divisor."""
    while b:
        a, b = b, a % b
    return a


def rand_bits(bits: int) -> int:
    """Uniform random integer in [0, 2**bits)."""
    value = int.from_bytes(os.urandom((bits + 7) // 8), "big")
    return value & ((1 << bits) - 1)


def is_prime(n: int, rounds: int = 40) -> bool:
    """Trial division by small primes followed by Miller-Rabin."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for p in _SMALL:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + int.from_bytes(os.urandom((n.bit_length() + 7) // 8), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    """Prime with the top two bits set (so p*q has exactly 2*bits bits) and gcd(p-1, E) == 1."""
    while True:
        candidate = rand_bits(bits) | (0b11 << (bits - 2)) | 1
        if gcd(candidate - 1, E) == 1 and is_prime(candidate):
            return candidate

"""Structural cryptanalysis and property tests adapted from cryptanalyze.py."""

from collections import Counter
import itertools
import random
import struct
import unicodedata
import unittest

import sinha
from sinha import (
    ALPHABET,
    DOM_HASH,
    DOM_MAC,
    MDS,
    MIN_LOGN,
    ROUNDS,
    SBOX,
    T0,
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    TAG_LEN,
    SinhaHash,
    SinhaRoll,
    _RC,
    _check_cost,
    _from_letters,
    _wrap,
    correct_check,
    decrypt,
    derive_key,
    encrypt,
    estimate_entropy,
    fingerprint,
    generate_key,
    generate_passphrase,
    ginv,
    gmul,
    mac_verify,
    perm,
    sinha_hash,
    sinha_mac,
    verify_check,
    with_check,
    xof,
)

_PARITY8 = [bin(x).count("1") & 1 for x in range(256)]


def _diff_uniformity(sbox):
    return max(
        max(Counter(sbox[x] ^ sbox[x ^ a] for x in range(256)).values())
        for a in range(1, 256)
    )


def _nonlinearity(sbox):
    worst = 0
    for a in range(1, 256):
        fw = [1 if _PARITY8[a & sbox[x]] == 0 else -1 for x in range(256)]
        h = 1
        while h < 256:
            for i in range(0, 256, h * 2):
                for j in range(i, i + h):
                    x, y = fw[j], fw[j + h]
                    fw[j], fw[j + h] = x + y, x - y
            h *= 2
        worst = max(worst, max(abs(v) for v in fw))
    return 128 - worst // 2


def _algeb_deg(sbox):
    max_deg = 0
    for bit in range(8):
        anf = [(sbox[x] >> bit) & 1 for x in range(256)]
        for i in range(8):
            for x in range(256):
                if x & (1 << i):
                    anf[x] ^= anf[x ^ (1 << i)]
        max_deg = max(max_deg, max((bin(x).count("1") for x in range(256) if anf[x]), default=0))
    return max_deg


def _matrix_rank_gf(mat):
    m = [row[:] for row in mat]
    rows, cols, rank = len(m), len(m[0]), 0
    for c in range(cols):
        pivot = next((i for i in range(rank, rows) if m[i][c]), None)
        if pivot is None:
            continue
        m[rank], m[pivot] = m[pivot], m[rank]
        inv = ginv(m[rank][c])
        m[rank] = [gmul(inv, v) for v in m[rank]]
        for i in range(rows):
            if i != rank and m[i][c]:
                factor = m[i][c]
                m[i] = [x ^ gmul(factor, y) for x, y in zip(m[i], m[rank])]
        rank += 1
    return rank


def _branch_number(mat):
    n = len(mat)
    worst = 99
    for i in range(n):
        for v in range(1, 256):
            y = [gmul(mat[r][i], v) for r in range(n)]
            worst = min(worst, 1 + sum(1 for z in y if z))
    for i in range(n):
        for j in range(i + 1, n):
            for v in (1, 0x55, 0xAA):
                y = [gmul(mat[r][i], v) ^ gmul(mat[r][j], 1) for r in range(n)]
                worst = min(worst, 2 + sum(1 for z in y if z))
    return worst


def _perm_bytes(bs):
    return struct.pack("<8Q", *perm(list(struct.unpack("<8Q", bs))))


def _one_round(cols, rc):
    c0, c1, c2, c3, c4, c5, c6, c7 = cols
    return [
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


class CryptanalyzeStructuralTests(unittest.TestCase):
    def test_sbox_properties(self):
        self.assertEqual(len(set(SBOX)), 256)
        self.assertEqual(sum(1 for x in range(256) if SBOX[x] == x), 0)
        self.assertEqual(sum(1 for x in range(256) if SBOX[x] == x ^ 255), 0)
        self.assertEqual(_diff_uniformity(SBOX), 4)
        self.assertEqual(_nonlinearity(SBOX), 112)
        self.assertEqual(_algeb_deg(SBOX), 7)

    def test_mds_matrix_properties(self):
        self.assertEqual(_matrix_rank_gf(MDS), 8)
        for k in (2, 3, 4):
            for rs in itertools.combinations(range(8), k):
                for cs in itertools.combinations(range(8), k):
                    sub = [[MDS[r][c] for c in cs] for r in rs]
                    self.assertEqual(_matrix_rank_gf(sub), k)
        self.assertEqual(_branch_number(MDS), 9)

    def test_permutation_diffusion_and_avalanche(self):
        rng = random.Random(0)
        seen = {_perm_bytes(bytes(rng.randrange(256) for _ in range(64))) for _ in range(500)}
        self.assertEqual(len(seen), 500)

        rng = random.Random(1234)
        flips = 0
        for _ in range(48):
            pt = bytes(rng.randrange(256) for _ in range(64))
            ct = _perm_bytes(pt)
            bit = rng.randrange(512)
            pt2 = bytearray(pt)
            pt2[bit >> 3] ^= 1 << (bit & 7)
            ct2 = _perm_bytes(bytes(pt2))
            flips += sum(bin(a ^ b).count("1") for a, b in zip(ct, ct2))
        avalanche = flips / 48
        self.assertGreaterEqual(avalanche, 240)
        self.assertLessEqual(avalanche, 272)

        rng = random.Random(99)
        byte_flips = 0
        for _ in range(24):
            pt = bytes(rng.randrange(256) for _ in range(64))
            bit = rng.randrange(512)
            pt2 = bytearray(pt)
            pt2[bit >> 3] ^= 1 << (bit & 7)
            c1 = list(struct.unpack("<8Q", pt))
            c2 = list(struct.unpack("<8Q", pt2))
            for ri in range(ROUNDS):
                c1 = _one_round(c1, _RC[ri])
                c2 = _one_round(c2, _RC[ri])
            byte_flips += sum(
                1 for a, b in zip(struct.pack("<8Q", *c1), struct.pack("<8Q", *c2)) if a != b
            )
        self.assertGreaterEqual(byte_flips / 24, 63.0)
        self.assertEqual(len({rc[0] & 0xFF for rc in _RC}), ROUNDS)

    def test_sponge_xof_domain_and_padding_separation(self):
        self.assertEqual(xof(b"t", 32, DOM_HASH), xof(b"t", 32, DOM_HASH))
        flips = sum(
            bin(p ^ q).count("1")
            for p, q in zip(xof(b"hello world", 32, DOM_HASH), xof(b"hello worle", 32, DOM_HASH))
        )
        self.assertGreaterEqual(flips, 110)
        self.assertLessEqual(flips, 146)
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, DOM_MAC))
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, sinha.DOM_ROLL))
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, 5))
        self.assertNotEqual(xof(b"a", 32, DOM_HASH), xof(b"a\x00", 32, DOM_HASH))
        self.assertNotEqual(xof(b"a", 32, DOM_HASH), xof(b"a" + b"\x00" * 16, 32, DOM_HASH))

    def test_aead_duplex_wrap(self):
        key, nonce, ad = b"\x42" * 32, b"\x00" * 16, b"header"
        ct, tag = _wrap(key, nonce, ad, b"secret", False)
        self.assertEqual(len(tag), TAG_LEN)
        self.assertEqual(_wrap(key, nonce, ad, ct, True)[0], b"secret")
        self.assertNotEqual(tag, _wrap(key, nonce, ad, b"secreu", False)[1])
        self.assertNotEqual(tag, _wrap(key, nonce[:15] + b"\x01", ad, b"secret", False)[1])
        self.assertNotEqual(tag, _wrap(key, nonce, b"HEADER", b"secret", False)[1])
        self.assertNotEqual(tag, _wrap(b"\x43" * 32, nonce, ad, b"secret", False)[1])

        ct_empty, _ = _wrap(key, nonce, b"", b"x", False)
        self.assertEqual(_wrap(key, nonce, b"", ct_empty, True)[0], b"x")

    def test_hash_mac_and_fingerprint_properties(self):
        self.assertEqual(len(sinha_hash("x", group=0)), 43)
        self.assertEqual(sinha_hash("abc"), sinha_hash("abc"))
        self.assertNotEqual(sinha_hash("abc"), sinha_hash("abd"))
        self.assertNotEqual(sinha_hash(""), sinha_hash("a"))
        self.assertEqual(sinha_hash("é"), sinha_hash(unicodedata.normalize("NFD", "é")))

        stream = SinhaHash()
        for ch in "hello":
            stream.update(ch)
        self.assertEqual(stream.letters(), sinha_hash("hello"))

        tag = sinha_mac("k1", "m")
        self.assertTrue(mac_verify("k1", "m", tag))
        self.assertFalse(mac_verify("k2", "m", tag))
        self.assertFalse(mac_verify("k1", "n", tag))

        fps = [fingerprint(f"user{i}") for i in range(200)]
        self.assertEqual(len(set(fps)), 200)

    def test_kdf_floor_and_entropy_ranges(self):
        salt = b"salt123456789012"
        k1 = derive_key(b"pw", salt, 10, 1)
        self.assertEqual(k1, derive_key(b"pw", salt, 10, 1))
        self.assertNotEqual(k1, derive_key(b"pw", b"salt123456789013", 10, 1))
        self.assertNotEqual(k1, derive_key(b"pw", salt, 10, 2))

        mem_bytes = (1 << MIN_LOGN) * 64
        self.assertGreaterEqual(mem_bytes, 64 * 1024 * 1024)
        _check_cost("pw", MIN_LOGN, 1, unsafe_low_cost=False)
        with self.assertRaises(ValueError):
            _check_cost("pw", 14, 1, unsafe_low_cost=False)

        for pw, lo, hi in [
            ("a", 0, 10),
            ("password", 0, 15),
            ("MySecret123!", 20, 60),
            ("correct horse battery staple", 30, 60),
            (generate_passphrase(128), 100, 200),
        ]:
            bits = estimate_entropy(pw)
            self.assertGreaterEqual(bits, lo, msg=pw)
            self.assertLessEqual(bits, hi, msg=pw)

    def test_wire_format_and_padme_bucketing(self):
        kw = dict(logn=8, unsafe_low_cost=True)
        pw = generate_passphrase(128)
        key = generate_key()

        self.assertEqual(decrypt(encrypt("hello", key=key), key=key), "hello")
        self.assertEqual(decrypt(encrypt("hello", password=pw, **kw), password=pw, **kw), "hello")
        self.assertEqual(
            decrypt(encrypt("hello", password=pw, key=key, **kw), password=pw, key=key, **kw),
            "hello",
        )
        self.assertEqual(decrypt(encrypt("", key=key), key=key), "")

        ct = encrypt("hello", key=key)
        tampered = ct[:-1] + ALPHABET[(ALPHABET.index(ct[-1]) + 1) % 64]
        with self.assertRaises(ValueError):
            decrypt(tampered, key=key)
        with self.assertRaises(ValueError):
            decrypt(encrypt("x", password=pw, **kw), password=generate_passphrase(128), **kw)

        lens = {n: len(_from_letters(encrypt(b"x" * n, key=key, group=0))) for n in (0, 10, 50, 100, 500)}
        self.assertTrue(lens[0] == lens[10] == lens[50])
        self.assertGreater(lens[100], lens[50])
        self.assertGreater(lens[500], lens[100])

    def test_roll_and_check_exhaustive_single_error(self):
        sr = SinhaRoll(seed="t")
        self.assertEqual(sr.hash("abc"), sr.hash("abc"))
        self.assertEqual(sr.find_all("abcabc", "abc"), [0, 3])
        self.assertEqual(sr.find_all("aaaa", "aa"), [0, 1, 2])
        self.assertEqual(len({sr.hash(f"item{i}") for i in range(5000)}), 5000)

        buckets = Counter(sr.bucket(f"k{i}", 16) for i in range(10000))
        self.assertLess(max(buckets.values()) - min(buckets.values()), 300)

        demo = "කඛගඝඞඅආ"
        coded = with_check(demo)
        self.assertTrue(verify_check(coded))

        check_typo = coded[:-1] + ALPHABET[(ALPHABET.index(coded[-1]) + 1) % 64]
        self.assertEqual(correct_check(check_typo)[0], coded)

        for i in range(len(demo)):
            for delta in range(1, 64):
                corrupted = list(demo)
                corrupted[i] = ALPHABET[(ALPHABET.index(corrupted[i]) + delta) % 64]
                fixed, _ = correct_check("".join(corrupted) + coded[-2:])
                self.assertEqual(fixed, coded)


if __name__ == "__main__":
    unittest.main()

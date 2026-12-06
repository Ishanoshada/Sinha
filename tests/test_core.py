"""Merged core, KAT, cryptanalysis/structural, encoding, KDF, cipher, and hashing tests."""

from __future__ import annotations

from collections import Counter
import itertools
import json
import os
import random
import struct
import unicodedata
import unittest

import sinha
from sinha import (
    ALPHABET, DOM_HASH, DOM_MAC, DOM_ROLL, HASH_LETTERS, LABEL, M64, MAX_LOGN,
    MAX_PASSES, MDS, MIN_BITS, MIN_LOGN, MIN_PAYLOAD, P61, RATE, ROUNDS, SBOX,
    T0, T1, T2, T3, T4, T5, T6, T7, TAG_LEN, SinhaCipher, SinhaHash, SinhaRoll,
    WeakPasswordError, _RC, _check_cost, _from_letters, _wrap, calibrate,
    check_letters, correct_check, crack_time, decrypt, derive_key, encrypt,
    estimate_entropy, fingerprint, generate_key, generate_passphrase, ginv,
    gmul, mac_verify, perm, sinha_hash, sinha_mac, verify_check, with_check, xof,
)
from sinha.core.permutation import _xor_into, perm_reference
from sinha.encoding import _to_letters

KAT = json.load(open(os.path.join(os.path.dirname(__file__), "core_kat.json")))
FAST = dict(logn=8, unsafe_low_cost=True)
_PARITY8 = [bin(x).count("1") & 1 for x in range(256)]


def _flip(text: str, index: int) -> str:
    other = ALPHABET[0] if text[index] != ALPHABET[0] else ALPHABET[1]
    return text[:index] + other + text[index + 1:]


def _diff_uniformity(sbox):
    return max(max(Counter(sbox[x] ^ sbox[x ^ a] for x in range(256)).values()) for a in range(1, 256))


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


def _perm_bytes(bs: bytes) -> bytes:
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


class TestCoreAndKat(unittest.TestCase):
    def test_constants_tables_and_gf_axioms(self):
        self.assertEqual(ROUNDS, 12)
        self.assertEqual(RATE, 16)
        self.assertEqual(TAG_LEN, 16)
        self.assertEqual(M64, (1 << 64) - 1)
        self.assertEqual(len(SBOX), 256)
        self.assertEqual(len(MDS), 8)
        for table in (T0, T1, T2, T3, T4, T5, T6, T7):
            self.assertEqual(len(table), 256)

        self.assertEqual(ginv(0), 0)
        for a in range(1, 256):
            inv = ginv(a)
            self.assertEqual(gmul(a, inv), 1)
            self.assertEqual(gmul(inv, a), 1)
            self.assertEqual(gmul(a, 0), 0)
            self.assertEqual(gmul(0, a), 0)
            self.assertEqual(gmul(a, 1), a)
        self.assertEqual(gmul(0x57, 0x83), gmul(0x83, 0x57))

    def test_kat_vectors_and_wrap_roundtrip(self):
        cols = [0x0123456789ABCDEF * (i + 1) & (2**64 - 1) for i in range(8)]
        self.assertEqual(perm(cols), KAT["perm"])
        self.assertEqual(sinha_hash("abc"), KAT["hash_abc"])
        self.assertEqual(sinha_hash("ශ්‍රී ලංකා" * 40), KAT["hash_long"])
        self.assertEqual(sinha_mac(b"k" * 32, b"data" * 50, 24), KAT["mac"])
        self.assertEqual(xof(b"x" * 37, 70, 12).hex(), KAT["xof"])

        key, nonce = bytes(range(32)), bytes(range(100, 116))
        for n in (0, 1, 15, 16, 17, 64, 100):
            data = bytes((i * 7) % 256 for i in range(n))
            ct, tag = _wrap(key, nonce, b"ad" * n, data, False)
            self.assertEqual([ct.hex(), tag.hex()], KAT[f"wrap{n}"])
            self.assertEqual(_wrap(key, nonce, b"ad" * n, ct, True)[0], data)

    def test_fast_perm_matches_reference_and_xor_into(self):
        cols = [0, 1, 2, 3, 4, 5, 6, 7]
        out1 = perm(cols)
        self.assertEqual(len(out1), 8)
        self.assertEqual(out1, perm(cols))
        self.assertNotEqual(out1, cols)

        rnd = random.Random(1234)
        for _ in range(500):
            rcols = [rnd.getrandbits(64) for _ in range(8)]
            self.assertEqual(perm(rcols), perm_reference(rcols))

        st = bytearray(range(64))
        ref = bytearray(st)
        for off, data in ((0, b""), (0, b"\xff"), (5, b"abc" * 5), (48, bytes(range(16)))):
            _xor_into(st, off, data)
            for i, b in enumerate(data):
                ref[off + i] ^= b
            self.assertEqual(st, ref)
        self.assertEqual(len(st), 64)


class TestStructuralProperties(unittest.TestCase):
    def test_sbox_and_mds_properties(self):
        self.assertEqual(len(set(SBOX)), 256)
        self.assertEqual(sum(1 for x in range(256) if SBOX[x] == x), 0)
        self.assertEqual(sum(1 for x in range(256) if SBOX[x] == x ^ 255), 0)
        self.assertEqual(_diff_uniformity(SBOX), 4)
        self.assertEqual(_nonlinearity(SBOX), 112)
        self.assertEqual(_algeb_deg(SBOX), 7)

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
            byte_flips += sum(1 for a, b in zip(struct.pack("<8Q", *c1), struct.pack("<8Q", *c2)) if a != b)
        self.assertGreaterEqual(byte_flips / 24, 63.0)
        self.assertEqual(len({rc[0] & 0xFF for rc in _RC}), ROUNDS)

    def test_sponge_xof_and_aead_duplex_wrap(self):
        self.assertEqual(xof(b"", 0, 8), b"")
        self.assertEqual(len(xof(b"abc", 40, 8)), 40)
        self.assertEqual(xof(b"t", 32, DOM_HASH), xof(b"t", 32, DOM_HASH))
        flips = sum(bin(p ^ q).count("1") for p, q in zip(xof(b"hello world", 32, DOM_HASH), xof(b"hello worle", 32, DOM_HASH)))
        self.assertGreaterEqual(flips, 110)
        self.assertLessEqual(flips, 146)
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, DOM_MAC))
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, DOM_ROLL))
        self.assertNotEqual(xof(b"x", 32, DOM_HASH), xof(b"x", 32, 5))
        self.assertNotEqual(xof(b"a", 32, DOM_HASH), xof(b"a\x00", 32, DOM_HASH))
        self.assertNotEqual(xof(b"a", 32, DOM_HASH), xof(b"a" + b"\x00" * 16, 32, DOM_HASH))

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


class TestEncodingKdfCipherAndHashing(unittest.TestCase):
    def test_alphabet_keygen_and_check_codes(self):
        self.assertEqual(len(ALPHABET), 64)
        self.assertEqual(len(set(ALPHABET)), 64)

        k11 = generate_key(group=11)
        self.assertEqual(len(k11.split(" ")), 4)
        self.assertEqual(len(k11.replace(" ", "")), 44)
        k0 = generate_key(group=0)
        self.assertNotIn(" ", k0)
        self.assertEqual(len(k0), 44)

        demo = "කඛගඝඞඅආ"
        chk = check_letters(demo)
        self.assertEqual(len(chk), 2)
        coded = with_check(demo)
        self.assertEqual(coded, demo + chk)
        self.assertTrue(verify_check(coded))
        self.assertEqual(correct_check(coded), (coded, "ok"))

        fixed_c0, st_c0 = correct_check(_flip(coded, len(coded) - 2))
        self.assertEqual((fixed_c0, st_c0), (coded, "corrected@check0"))
        fixed_c1, st_c1 = correct_check(_flip(coded, len(coded) - 1))
        self.assertEqual((fixed_c1, st_c1), (coded, "corrected@check1"))
        self.assertEqual(correct_check(coded[:2])[1], "uncorrectable")
        self.assertFalse(verify_check(coded[:1]))
        with self.assertRaises(ValueError):
            check_letters("not-sinhala-abc")

        for i in range(len(demo)):
            for delta in range(1, 64):
                corrupted = list(demo)
                corrupted[i] = ALPHABET[(ALPHABET.index(corrupted[i]) + delta) % 64]
                fixed, status = correct_check("".join(corrupted) + coded[-2:])
                self.assertEqual(fixed, coded)
                self.assertEqual(status, f"corrected@{i}")

    def test_kdf_entropy_passphrase_and_crack_time(self):
        self.assertEqual(MIN_LOGN, 20)
        self.assertEqual(MAX_LOGN, 22)
        self.assertEqual(MAX_PASSES, 8)
        self.assertGreaterEqual((1 << MIN_LOGN) * 64, 64 * 1024 * 1024)

        salt = b"salt123456789012"
        k1 = derive_key(b"pw", salt, 10, 1)
        self.assertEqual(len(k1), 32)
        self.assertEqual(k1, derive_key(b"pw", salt, 10, 1))
        self.assertNotEqual(k1, derive_key(b"pw", b"salt123456789013", 10, 1))
        self.assertNotEqual(k1, derive_key(b"pw", salt, 10, 2))

        _check_cost("pw", MIN_LOGN, 1, unsafe_low_cost=False)
        with self.assertRaises(ValueError):
            _check_cost("pw", 14, 1, unsafe_low_cost=False)

        logn, passes = calibrate(seconds=0.05)
        self.assertGreaterEqual(logn, MIN_LOGN)
        self.assertLessEqual(logn, MAX_LOGN)
        self.assertGreaterEqual(passes, 1)
        self.assertLessEqual(passes, MAX_PASSES)

        self.assertEqual(estimate_entropy(""), 0.0)
        phrase = generate_passphrase(bits=128, per_word=3)
        for word in phrase.split(" "):
            self.assertLessEqual(len(word), 6)
        for pw, lo, hi in [
            ("a", 0, 10), ("password", 0, 15), ("password123", 0, 64),
            ("MySecret123!", 20, 60), ("correct horse battery staple", 30, 60), (phrase, 100, 200),
        ]:
            bits = estimate_entropy(pw)
            self.assertGreaterEqual(bits, lo, msg=pw)
            self.assertLessEqual(bits, hi, msg=pw)

        self.assertIn("seconds", crack_time(10, 1e6))
        self.assertIn("minutes", crack_time(28, 1e6))
        self.assertIn("hours", crack_time(34, 1e6))
        self.assertIn("days", crack_time(39, 1e6))
        self.assertIn("years", crack_time(128, 1e6))

    def test_encrypt_decrypt_modes_padme_and_tamper(self):
        self.assertEqual(LABEL, b"SINHA3.1")
        self.assertEqual(MIN_BITS, 64)
        self.assertEqual(MIN_PAYLOAD, 64)

        key = generate_key()
        phrase = generate_passphrase(128)

        self.assertEqual(decrypt(encrypt("", key=key), key=key), "")
        ct_str = encrypt("ආයුබෝවන්", key=key, group=4)
        self.assertEqual(decrypt(ct_str, key=key), "ආයුබෝවන්")

        raw = b"\x00\x01\x02hello"
        ct_bytes = encrypt(bytearray(raw), key=key)
        self.assertEqual(decrypt(ct_bytes, key=key, as_str=False), raw)

        with self.assertRaises(WeakPasswordError):
            encrypt("secret", password="password123", **FAST)
        ct_weak = encrypt("x", password="1234", allow_weak=True, **FAST)
        self.assertEqual(decrypt(ct_weak, password="1234", **FAST), "x")
        ct_pw = encrypt("hello", password=phrase, **FAST)
        self.assertEqual(decrypt(ct_pw, password=phrase, **FAST), "hello")
        with self.assertRaises(ValueError):
            decrypt(ct_pw, password=generate_passphrase(128), **FAST)
        with self.assertRaises(ValueError):
            encrypt("x")
        with self.assertRaises(ValueError):
            encrypt("x", password=phrase, logn=8, unsafe_low_cost=False)

        cipher = SinhaCipher(password=phrase, key=key, passes=1, **FAST)
        ct_dual = cipher.encrypt("dual-msg", group=0)
        self.assertNotIn(" ", ct_dual)
        self.assertEqual(cipher.decrypt(ct_dual), "dual-msg")
        self.assertEqual(cipher.decrypt(ct_dual, as_str=False), b"dual-msg")
        with self.assertRaises(ValueError):
            cipher.decrypt(_flip(ct_dual, len(ct_dual) - 1))

        ct_key = encrypt("hello", key=key)
        with self.assertRaises(ValueError):
            decrypt(_flip(ct_key, len(ct_key) - 1), key=key)

        lens = {n: len(_from_letters(encrypt(b"x" * n, key=key, group=0))) for n in (0, 10, 50, 100, 500)}
        self.assertTrue(lens[0] == lens[10] == lens[50])
        self.assertGreater(lens[100], lens[50])
        self.assertGreater(lens[500], lens[100])

    def test_hashing_mac_fingerprint_and_rolling(self):
        self.assertEqual(DOM_HASH, 8)
        self.assertEqual(DOM_MAC, 9)
        self.assertEqual(DOM_ROLL, 10)
        self.assertEqual(HASH_LETTERS, 43)
        self.assertEqual(P61, (1 << 61) - 1)

        h1 = SinhaHash(b"hello ")
        h2 = h1.copy()
        h1.update(b"world")
        h2.update(b"planet")
        self.assertNotEqual(h1.digest(), h2.digest())
        self.assertEqual(len(h1.digest(64)), 64)
        self.assertEqual(h1.letters(n=43, group=0), sinha_hash("hello world"))
        self.assertNotEqual(sinha_hash(""), sinha_hash("a"))
        self.assertNotEqual(sinha_hash("abc"), sinha_hash("abd"))
        self.assertEqual(len(sinha_hash(memoryview(b"abc"), letters=16, group=4).split(" ")), 4)

        stream = SinhaHash()
        for ch in "hello":
            stream.update(ch)
        self.assertEqual(stream.letters(), sinha_hash("hello"))

        nfd = unicodedata.normalize("NFD", "é")
        nfc = unicodedata.normalize("NFC", "é")
        self.assertEqual(sinha_hash(nfd), sinha_hash(nfc))
        self.assertNotEqual(sinha_hash(nfd, normalize=False), sinha_hash(nfc, normalize=False))

        self.assertEqual(len(fingerprint("ishan", letters=8)), 8)
        self.assertEqual(len(fingerprint("ishan", letters=10)), 10)
        self.assertEqual(len({fingerprint(f"user{i}") for i in range(200)}), 200)

        tag = sinha_mac("k", "msg", letters=22)
        self.assertEqual(len(tag), 22)
        self.assertTrue(mac_verify("k", "msg", tag, letters=22))
        self.assertFalse(mac_verify("k", "msg", tag[:-1], letters=22))
        self.assertFalse(mac_verify("k2", "msg", tag, letters=22))
        self.assertFalse(mac_verify("k", "other", tag, letters=22))

        r1 = SinhaRoll(seed="fixed")
        r2 = SinhaRoll(seed="fixed")
        r_rand = SinhaRoll()
        self.assertEqual(r1.base, r2.base)
        self.assertEqual(r1.hash("item"), r2.hash("item"))
        self.assertEqual(r1.hash(b"item"), r2.hash(bytearray(b"item")))
        self.assertEqual(SinhaRoll.bucket_of(r1.hash("item"), 128), r1.bucket("item", 128))
        self.assertLess(r_rand.bucket("item", 64), 64)
        self.assertEqual(r1.find_all("abababa", "aba"), [0, 2, 4])
        self.assertEqual(r1.find_all("aaaa", "aa"), [0, 1, 2])
        self.assertEqual(r1.find_all("abc", ""), [])
        self.assertEqual(r1.find_all("abc", "abcd"), [])
        self.assertEqual(len({r1.hash(f"item{i}") for i in range(5000)}), 5000)
        buckets = Counter(r1.bucket(f"k{i}", 16) for i in range(10000))
        self.assertLess(max(buckets.values()) - min(buckets.values()), 300)


if __name__ == "__main__":
    unittest.main()
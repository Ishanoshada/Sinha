"""Comprehensive unit tests exercising every public function, class, and method in sinha."""

import contextlib
import io
import os
import tempfile
import unittest

import sinha
import sinha.cipher
import sinha.cli
import sinha.core
import sinha.encoding
import sinha.hashing
import sinha.kdf
import sinha.rsa


class TestCoreFunctions(unittest.TestCase):
    def test_constants_and_tables(self):
        self.assertEqual(sinha.ROUNDS, 12)
        self.assertEqual(sinha.RATE, 16)
        self.assertEqual(sinha.TAG_LEN, 16)
        self.assertEqual(sinha.M64, (1 << 64) - 1)
        self.assertEqual(len(sinha.SBOX), 256)
        self.assertEqual(len(sinha.MDS), 8)
        for table in (sinha.T0, sinha.T1, sinha.T2, sinha.T3, sinha.T4, sinha.T5, sinha.T6, sinha.T7):
            self.assertEqual(len(table), 256)

    def test_gmul_and_ginv_field_axioms(self):
        self.assertEqual(sinha.ginv(0), 0)
        for a in range(1, 256):
            inv = sinha.ginv(a)
            self.assertEqual(sinha.gmul(a, inv), 1)
            self.assertEqual(sinha.gmul(inv, a), 1)
            self.assertEqual(sinha.gmul(a, 0), 0)
            self.assertEqual(sinha.gmul(0, a), 0)
            self.assertEqual(sinha.gmul(a, 1), a)
        self.assertEqual(sinha.gmul(0x57, 0x83), sinha.gmul(0x83, 0x57))

    def test_perm_and_xof(self):
        cols = [0, 1, 2, 3, 4, 5, 6, 7]
        out1 = sinha.perm(cols)
        out2 = sinha.perm(cols)
        self.assertEqual(len(out1), 8)
        self.assertEqual(out1, out2)
        self.assertNotEqual(out1, cols)

        d1 = sinha.xof(b"abc", 40, 8)
        d2 = sinha.xof(b"abc", 40, 9)
        self.assertEqual(len(d1), 40)
        self.assertNotEqual(d1, d2)
        self.assertEqual(sinha.xof(b"", 0, 8), b"")


class TestEncodingFunctions(unittest.TestCase):
    def test_alphabet_and_generate_key(self):
        self.assertEqual(len(sinha.ALPHABET), 64)
        self.assertEqual(len(set(sinha.ALPHABET)), 64)

        k11 = sinha.generate_key(group=11)
        self.assertEqual(len(k11.split(" ")), 4)
        self.assertEqual(len(k11.replace(" ", "")), 44)

        k0 = sinha.generate_key(group=0)
        self.assertNotIn(" ", k0)
        self.assertEqual(len(k0), 44)

    def test_check_letters_with_verify_and_correct(self):
        payload = "කඛගඝඞඅආ"
        chk = sinha.check_letters(payload)
        self.assertEqual(len(chk), 2)
        coded = sinha.with_check(payload)
        self.assertEqual(coded, payload + chk)
        self.assertTrue(sinha.verify_check(coded))

        fixed_ok, status_ok = sinha.correct_check(coded)
        self.assertEqual((fixed_ok, status_ok), (coded, "ok"))

        # Corrupt data symbol
        bad_data = coded[:1] + (sinha.ALPHABET[0] if coded[1] != sinha.ALPHABET[0] else sinha.ALPHABET[1]) + coded[2:]
        self.assertFalse(sinha.verify_check(bad_data))
        fixed, status = sinha.correct_check(bad_data)
        self.assertEqual(fixed, coded)
        self.assertEqual(status, "corrected@1")

        # Corrupt check0 and check1
        alt_c0 = sinha.ALPHABET[0] if coded[-2] != sinha.ALPHABET[0] else sinha.ALPHABET[1]
        fixed_c0, st_c0 = sinha.correct_check(coded[:-2] + alt_c0 + coded[-1])
        self.assertEqual((fixed_c0, st_c0), (coded, "corrected@check0"))

        alt_c1 = sinha.ALPHABET[0] if coded[-1] != sinha.ALPHABET[0] else sinha.ALPHABET[1]
        fixed_c1, st_c1 = sinha.correct_check(coded[:-1] + alt_c1)
        self.assertEqual((fixed_c1, st_c1), (coded, "corrected@check1"))

        # Uncorrectable (too short / too long)
        self.assertEqual(sinha.correct_check(coded[:2])[1], "uncorrectable")
        self.assertFalse(sinha.verify_check(coded[:1]))
        with self.assertRaises(ValueError):
            sinha.check_letters("not-sinhala-abc")


class TestKdfFunctions(unittest.TestCase):
    def test_derive_key_and_calibrate(self):
        self.assertEqual(sinha.MIN_LOGN, 20)
        self.assertEqual(sinha.MAX_LOGN, 22)
        self.assertEqual(sinha.MAX_PASSES, 8)

        k1 = sinha.derive_key(b"secret", b"0123456789abcdef", 8, 1)
        k2 = sinha.derive_key(b"secret", b"fedcba9876543210", 8, 1)
        k3 = sinha.derive_key(b"secret", b"0123456789abcdef", 8, 2)
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(k1, k3)

        logn, passes = sinha.calibrate(seconds=0.05)
        self.assertGreaterEqual(logn, sinha.MIN_LOGN)
        self.assertLessEqual(logn, sinha.MAX_LOGN)
        self.assertGreaterEqual(passes, 1)
        self.assertLessEqual(passes, sinha.MAX_PASSES)

    def test_entropy_crack_time_and_passphrase(self):
        self.assertEqual(sinha.estimate_entropy(""), 0.0)
        self.assertLess(sinha.estimate_entropy("password123"), 64.0)

        phrase = sinha.generate_passphrase(bits=128, per_word=3)
        self.assertGreaterEqual(sinha.estimate_entropy(phrase), 100.0)
        for word in phrase.split(" "):
            self.assertLessEqual(len(word), 6)

        self.assertIn("seconds", sinha.crack_time(10, 1e6))
        self.assertIn("minutes", sinha.crack_time(28, 1e6))
        self.assertIn("hours", sinha.crack_time(34, 1e6))
        self.assertIn("days", sinha.crack_time(39, 1e6))
        self.assertIn("years", sinha.crack_time(128, 1e6))


class TestCipherFunctions(unittest.TestCase):
    def test_encrypt_decrypt_and_sinha_cipher_methods(self):
        self.assertEqual(sinha.LABEL, b"SINHA3.1")
        self.assertEqual(sinha.MIN_BITS, 64)
        self.assertEqual(sinha.MIN_PAYLOAD, 64)

        key = sinha.generate_key()
        phrase = sinha.generate_passphrase(128)

        # Functional API: str, bytes, bytearray, memoryview
        ct_str = sinha.encrypt("ආයුබෝවන්", key=key, group=4)
        self.assertEqual(sinha.decrypt(ct_str, key=key), "ආයුබෝවන්")

        raw = b"\x00\x01\x02hello"
        ct_bytes = sinha.encrypt(bytearray(raw), key=key)
        self.assertEqual(sinha.decrypt(ct_bytes, key=key, as_str=False), raw)

        # Password mode & WeakPasswordError
        with self.assertRaises(sinha.WeakPasswordError):
            sinha.encrypt("x", password="1234", logn=8, unsafe_low_cost=True)

        ct_weak = sinha.encrypt("x", password="1234", logn=8, allow_weak=True, unsafe_low_cost=True)
        self.assertEqual(sinha.decrypt(ct_weak, password="1234", logn=8, unsafe_low_cost=True), "x")

        # Missing credentials & out-of-range cost
        with self.assertRaises(ValueError):
            sinha.encrypt("x")
        with self.assertRaises(ValueError):
            sinha.encrypt("x", password=phrase, logn=8, unsafe_low_cost=False)

        # SinhaCipher facade
        cipher = sinha.SinhaCipher(password=phrase, key=key, logn=8, passes=1, unsafe_low_cost=True)
        ct_dual = cipher.encrypt("dual-msg", group=0)
        self.assertNotIn(" ", ct_dual)
        self.assertEqual(cipher.decrypt(ct_dual), "dual-msg")
        self.assertEqual(cipher.decrypt(ct_dual, as_str=False), b"dual-msg")


class TestHashingFunctions(unittest.TestCase):
    def test_sinha_hash_class_and_helpers(self):
        self.assertEqual(sinha.DOM_HASH, 8)
        self.assertEqual(sinha.DOM_MAC, 9)
        self.assertEqual(sinha.DOM_ROLL, 10)
        self.assertEqual(sinha.HASH_LETTERS, 43)
        self.assertEqual(sinha.P61, (1 << 61) - 1)

        h1 = sinha.SinhaHash(b"hello ")
        h2 = h1.copy()
        h1.update(b"world")
        h2.update(b"planet")
        self.assertNotEqual(h1.digest(), h2.digest())
        self.assertEqual(len(h1.digest(64)), 64)
        self.assertEqual(h1.letters(n=43, group=0), sinha.sinha_hash("hello world"))
        self.assertEqual(len(sinha.sinha_hash(memoryview(b"abc"), letters=16, group=4).split(" ")), 4)

        # NFC normalization parity
        nfd = "e\u0301"
        nfc = "\u00e9"
        self.assertEqual(sinha.sinha_hash(nfd), sinha.sinha_hash(nfc))
        self.assertNotEqual(sinha.sinha_hash(nfd, normalize=False), sinha.sinha_hash(nfc, normalize=False))

        fp = sinha.fingerprint("ishan", letters=10)
        self.assertEqual(len(fp), 10)

        tag = sinha.sinha_mac("k", "msg", letters=22)
        self.assertEqual(len(tag), 22)
        self.assertTrue(sinha.mac_verify("k", "msg", tag, letters=22))
        self.assertFalse(sinha.mac_verify("k", "msg", tag[:-1], letters=22))
        self.assertFalse(sinha.mac_verify("k2", "msg", tag, letters=22))

    def test_sinha_roll_all_methods(self):
        r1 = sinha.SinhaRoll(seed="fixed")
        r2 = sinha.SinhaRoll(seed="fixed")
        r_rand = sinha.SinhaRoll()
        self.assertEqual(r1.base, r2.base)
        self.assertEqual(r1.hash("item"), r2.hash("item"))
        self.assertEqual(r1.hash(b"item"), r2.hash(bytearray(b"item")))
        self.assertEqual(sinha.SinhaRoll.bucket_of(r1.hash("item"), 128), r1.bucket("item", 128))
        self.assertLess(r_rand.bucket("item", 64), 64)
        self.assertEqual(r1.find_all("abababa", "aba"), [0, 2, 4])
        self.assertEqual(r1.find_all("abc", ""), [])
        self.assertEqual(r1.find_all("abc", "abcd"), [])


class TestRsaFunctions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = sinha.generate_keypair(1024, unsafe_small=True)

    def test_key_classes_and_methods(self):
        self.assertEqual(self.pub.bits, 1024)
        self.assertEqual(self.pub.size, 128)
        self.assertIn("1024 bits", repr(self.pub))
        self.assertIn("secret hidden", repr(self.priv))
        self.assertEqual(self.priv.public.n, self.pub.n)
        self.assertEqual(self.priv._raw(pow(42, self.pub.e, self.pub.n)), 42)

        with self.assertRaises(ValueError):
            sinha.generate_keypair(1025, unsafe_small=True)
        with self.assertRaises(ValueError):
            sinha.generate_keypair(1024, unsafe_small=False)

    def test_export_import_fp_encrypt_decrypt_sign_verify(self):
        pub_txt = sinha.export_public(self.pub, group=8)
        pub_loaded = sinha.import_public(pub_txt)
        self.assertEqual(sinha.key_fingerprint(pub_loaded), sinha.key_fingerprint(self.pub))

        # Unsealed private key
        priv_plain = sinha.export_private(self.priv, group=8)
        self.assertEqual(sinha.import_private(priv_plain).d, self.priv.d)

        # Invalid KDF name
        with self.assertRaises(ValueError):
            sinha.export_private(self.priv, password="pw", kdf="invalid")
        with self.assertRaises(ValueError):
            sinha.import_private(priv_plain, kdf="invalid")

        # Sealed via scrypt (if available) and sinha
        pw = sinha.generate_passphrase(128)
        priv_sinha = sinha.export_private(
            self.priv, pw, kdf="sinha", logn=8, passes=1, unsafe_low_cost=True
        )
        loaded_sinha = sinha.import_private(
            priv_sinha, pw, kdf="sinha", logn=8, passes=1, unsafe_low_cost=True
        )
        self.assertEqual(loaded_sinha.d, self.priv.d)

        if sinha.rsa.SCRYPT_AVAILABLE:
            priv_scrypt = sinha.export_private(self.priv, pw, kdf="scrypt", scrypt_logn=15)
            self.assertEqual(sinha.import_private(priv_scrypt, pw).d, self.priv.d)
            with self.assertRaises(ValueError):
                sinha.import_private(priv_scrypt)

        # Encrypt/decrypt pk (str + bytes + tamper)
        ct = sinha.encrypt_pk("rsa-hello", self.pub)
        self.assertEqual(sinha.decrypt_pk(ct, self.priv, as_str=True), "rsa-hello")
        self.assertEqual(sinha.decrypt_pk(ct, self.priv, as_str=False), b"rsa-hello")
        with self.assertRaises(sinha.SinhaRSAError):
            sinha.decrypt_pk("not-valid", self.priv)

        # Sign & verify
        sig = sinha.sign(b"contract-v1", self.priv)
        self.assertTrue(sinha.verify(b"contract-v1", sig, self.pub))
        self.assertFalse(sinha.verify(b"contract-v2", sig, self.pub))
        self.assertFalse(sinha.verify(b"contract-v1", "bad-sig", self.pub))


class TestCliFunctions(unittest.TestCase):
    def test_build_parser_and_main_help_version_errors(self):
        parser = sinha.cli.build_parser()
        self.assertEqual(parser.prog, "sinha")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = sinha.cli.main([])
        self.assertEqual(code, 0)
        self.assertIn("sinha", buf.getvalue())

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            bad_code = sinha.cli.main(["hash-file", os.path.join(tempfile.gettempdir(), "no_such_sinha_file.bin")])
        self.assertEqual(bad_code, 1)
        self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()

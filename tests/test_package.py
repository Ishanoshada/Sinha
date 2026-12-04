import importlib.util
import pathlib
import unittest

import sinha
import sinha.cipher
import sinha.core
import sinha.encoding
import sinha.hashing
import sinha.kdf


def _load_t2_sinha():
    root = pathlib.Path(__file__).resolve().parent.parent
    for rel in (".research/t2/sinha.py", "t2/sinha.py"):
        path = root / rel
        if path.exists():
            spec = importlib.util.spec_from_file_location("t2_sinha", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    return None


class PackageApiTests(unittest.TestCase):
    def test_key_cipher_round_trip(self):
        key = sinha.generate_key()
        cipher = sinha.SinhaCipher(key=key)
        ciphertext = cipher.encrypt("package test")
        self.assertEqual(cipher.decrypt(ciphertext), "package test")

    def test_password_and_dual_mode_round_trip(self):
        with self.assertRaises(sinha.WeakPasswordError):
            sinha.encrypt("secret", password="password123", logn=8, unsafe_low_cost=True)

        passphrase = sinha.generate_passphrase(128)
        key = sinha.generate_key()
        cipher = sinha.SinhaCipher(
            password=passphrase,
            key=key,
            logn=8,
            passes=1,
            unsafe_low_cost=True,
        )
        encoded = cipher.encrypt("ආයුබෝවන්")
        self.assertEqual(cipher.decrypt(encoded), "ආයුබෝවන්")

    def test_bytes_round_trip_and_tamper_rejection(self):
        key = sinha.generate_key()
        ciphertext = sinha.encrypt(b"\x00payload", key=key)
        self.assertEqual(sinha.decrypt(ciphertext, key=key, as_str=False), b"\x00payload")
        replacement = sinha.ALPHABET[(sinha.ALPHABET.index(ciphertext[-1]) + 1) % 64]
        with self.assertRaises(ValueError):
            sinha.decrypt(ciphertext[:-1] + replacement, key=key)

    def test_hash_mac_and_roll(self):
        original = sinha.SinhaHash(b"first ")
        copied = original.copy()
        original.update(b"message")
        copied.update(b"message")
        self.assertEqual(original.digest(), copied.digest())
        self.assertEqual(original.digest(), sinha.SinhaHash(b"first message").digest())

        tag = sinha.sinha_mac("key", "message")
        self.assertTrue(sinha.mac_verify("key", "message", tag))
        self.assertFalse(sinha.mac_verify("wrong", "message", tag))
        self.assertEqual(len(sinha.fingerprint("ishan")), 8)

        roller = sinha.SinhaRoll(seed="demo")
        self.assertEqual(roller.find_all("abcabc", "abc"), [0, 3])
        self.assertLess(roller.bucket("item", 64), 64)

    def test_check_code_corrects_single_symbol(self):
        encoded = sinha.with_check("කඛගඝඞඅආ")
        damaged = encoded[:2] + ("අ" if encoded[2] != "අ" else "ආ") + encoded[3:]
        fixed, status = sinha.correct_check(damaged)
        self.assertEqual(fixed, encoded)
        self.assertTrue(status.startswith("corrected@"))
        self.assertTrue(sinha.verify_check(fixed))

    def test_subpackage_exports_match_top_level(self):
        self.assertEqual(sinha.__version__, "1.0.0")
        self.assertIs(sinha.core.perm, sinha.perm)
        self.assertIs(sinha.encoding.generate_key, sinha.generate_key)
        self.assertIs(sinha.kdf.derive_key, sinha.derive_key)
        self.assertIs(sinha.cipher.SinhaCipher, sinha.SinhaCipher)
        self.assertIs(sinha.hashing.SinhaHash, sinha.SinhaHash)
        self.assertEqual(sinha.M64, (1 << 64) - 1)

    def test_parity_with_t2_sinha(self):
        t2 = _load_t2_sinha()
        if t2 is None:
            self.skipTest("Monolithic research reference script is not present")
        self.assertEqual(set(sinha.__all__), set(t2.__all__))
        self.assertEqual(sinha.__version__, t2.__version__)
        self.assertEqual(sinha.M64, t2.M64)

        key = t2.generate_key()
        self.assertEqual(
            sinha.decrypt(t2.encrypt("cross check", key=key), key=key),
            "cross check",
        )
        self.assertEqual(
            t2.SinhaCipher(key=key).decrypt(sinha.SinhaCipher(key=key).encrypt("facade")),
            "facade",
        )
        self.assertEqual(sinha.sinha_hash("ආයුබෝවන්"), t2.sinha_hash("ආයුබෝවන්"))
        self.assertEqual(sinha.sinha_mac("k", "m"), t2.sinha_mac("k", "m"))
        self.assertEqual(sinha.with_check("කඛගඝඞඅආ"), t2.with_check("කඛගඝඞඅආ"))
        self.assertEqual(
            sinha.derive_key(b"pw", b"0123456789abcdef", 8, 1),
            t2.derive_key(b"pw", b"0123456789abcdef", 8, 1),
        )


if __name__ == "__main__":
    unittest.main()

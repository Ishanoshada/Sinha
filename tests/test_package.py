import unittest

import sinha
import sinha.cipher
import sinha.core
import sinha.encoding
import sinha.hashing
import sinha.kdf
import sinha.rsa            # v1.1.1 public-key layer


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
        self.assertEqual(sinha.__version__, "1.1.1")
        self.assertIs(sinha.core.perm, sinha.perm)
        self.assertIs(sinha.encoding.generate_key, sinha.generate_key)
        self.assertIs(sinha.kdf.derive_key, sinha.derive_key)
        self.assertIs(sinha.cipher.SinhaCipher, sinha.SinhaCipher)
        self.assertIs(sinha.hashing.SinhaHash, sinha.SinhaHash)
        self.assertEqual(sinha.M64, (1 << 64) - 1)

    def test_rsa_exports_are_reachable_from_top_level(self):
        # Every RSA name a user is expected to call must be importable from
        # the top-level package, not only from sinha.rsa.
        #
        # Two names are special:
        #   * SCRYPT_AVAILABLE — internal feature flag, sinha.rsa-only by design.
        #   * MIN_BITS         — a deliberate name collision (see below), so the
        #                        top-level and sinha.rsa values intentionally differ.
        excluded = {"SCRYPT_AVAILABLE", "MIN_BITS"}
        user_facing = set(sinha.rsa.__all__) - excluded
        self.assertEqual(user_facing - set(sinha.__all__), set())
        for name in user_facing:
            self.assertIs(getattr(sinha, name), getattr(sinha.rsa, name), msg=name)

        # MIN_BITS is a name collision: v1.0.0 password floor vs v1.1.1 RSA floor.
        # Pin both so any future drift is caught rather than silently accepted.
        self.assertEqual(sinha.MIN_BITS, 64)          # v1.0.0 password/entropy floor
        self.assertEqual(sinha.rsa.MIN_BITS, 2048)    # v1.1.1 RSA modulus floor

        self.assertEqual(sinha.__version__, "1.1.1")

    def test_pep561_py_typed_and_annotations(self):
        import pathlib
        import typing

        pkg_root = pathlib.Path(sinha.__file__).resolve().parent
        self.assertTrue((pkg_root / "py.typed").is_file())
        for fn in (sinha.encrypt, sinha.decrypt, sinha.sinha_hash, sinha.generate_keypair):
            hints = typing.get_type_hints(fn)
            self.assertIn("return", hints)


if __name__ == "__main__":
    unittest.main()
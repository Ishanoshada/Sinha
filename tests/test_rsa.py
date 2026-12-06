"""Merged tests for sinha.rsa public-key crypto."""

import os
import sys
import unittest

import sinha
from sinha import (
    SinhaRSAError, generate_passphrase, decrypt_pk, encrypt_pk, export_private, export_public,
    generate_keypair, import_private, import_public, key_fingerprint, sign, verify,
    WeakPasswordError,
)
from sinha.encoding import ALPHABET, _from_letters, _to_letters
from sinha.rsa import SCRYPT_AVAILABLE

FAST = dict(logn=8, unsafe_low_cost=True)
_POSIX = sys.platform != "win32"


def _flip(text, index):
    other = ALPHABET[0] if text[index] != ALPHABET[0] else ALPHABET[1]
    return text[:index] + other + text[index + 1:]


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.prv = generate_keypair(1024, unsafe_small=True)
        cls.pub2, cls.prv2 = generate_keypair(1024, unsafe_small=True)

    def test_version_exports(self):
        self.assertEqual(sinha.__version__, "1.2.0")
        for name in ("generate_keypair", "encrypt_pk", "decrypt_pk", "sign", "verify"):
            self.assertIn(name, sinha.__all__)

    def test_key_classes_and_policy(self):
        self.assertEqual(self.pub.bits, 1024)
        self.assertEqual(self.pub.size, 128)
        self.assertIn("1024 bits", repr(self.pub))
        self.assertIn("secret hidden", repr(self.prv))
        self.assertNotIn(str(self.prv.d), repr(self.prv))
        self.assertEqual(self.prv.public.n, self.pub.n)
        self.assertEqual(self.prv._raw(pow(42, self.pub.e, self.pub.n)), 42)

        with self.assertRaises(ValueError):
            generate_keypair(1024)                     # below default floor
        with self.assertRaises(ValueError):
            generate_keypair(512, unsafe_small=True)   # below hard floor
        with self.assertRaises(ValueError):
            generate_keypair(1025, unsafe_small=True)  # not multiple of 16
        with self.assertRaises(ValueError):
            generate_keypair(2050)

    def test_roundtrip_sizes_and_types(self):
        for msg in ["", "a", "ආයුබෝවන් 🔐", "x" * 500, b"\x00\x01\xff" * 100]:
            c = encrypt_pk(msg, self.pub)
            self.assertEqual(decrypt_pk(c, self.prv, as_str=isinstance(msg, str)), msg)

    def test_probabilistic(self):
        self.assertNotEqual(encrypt_pk("same", self.pub), encrypt_pk("same", self.pub))

    def test_wrong_key_and_tamper_rejected(self):
        c = encrypt_pk("secret", self.pub)
        with self.assertRaises(SinhaRSAError):
            decrypt_pk(c, self.prv2)
        flat = c.replace(" ", "")
        for i in (0, 10, len(flat) // 2, len(flat) - 1):
            with self.assertRaises(SinhaRSAError):
                decrypt_pk(_flip(flat, i), self.prv)
        with self.assertRaises(SinhaRSAError):
            decrypt_pk("abc", self.prv)
        with self.assertRaises(SinhaRSAError):
            decrypt_pk(flat[:-4], self.prv)

    def test_sign_verify(self):
        sig = sign("pay 100", self.prv)
        self.assertTrue(verify("pay 100", sig, self.pub))
        self.assertFalse(verify("pay 900", sig, self.pub))
        self.assertFalse(verify("pay 100", sig, self.pub2.__class__(self.pub2.n)))
        flat = sig.replace(" ", "")
        self.assertFalse(verify("pay 100", _flip(flat, 5), self.pub))
        self.assertFalse(verify("pay 100", flat[:-4], self.pub))
        self.assertFalse(verify("pay 100", "not letters", self.pub))
        self.assertNotEqual(sign("m", self.prv), sign("m", self.prv))
        sig_b = sign(b"\x00\x01contract-v1", self.prv)
        self.assertTrue(verify(b"\x00\x01contract-v1", sig_b, self.pub))
        self.assertFalse(verify(b"\x00\x01contract-v2", sig_b, self.pub))

    def test_key_text_sealing_and_fingerprint(self):
        pub_txt = export_public(self.pub, group=8)
        pub = import_public(pub_txt)
        prv = import_private(export_private(self.prv, group=8))
        self.assertEqual((pub.n, prv.d), (self.pub.n, self.prv.d))
        self.assertEqual(key_fingerprint(self.pub), key_fingerprint(pub))
        self.assertNotEqual(key_fingerprint(self.pub), key_fingerprint(self.pub2))

        with self.assertRaises(ValueError):
            import_public(_flip(pub_txt.replace(" ", ""), 7))
        with self.assertRaises(ValueError):
            import_private(pub_txt)
        with self.assertRaises(ValueError):
            export_private(self.prv, password="pw", kdf="invalid")
        with self.assertRaises(ValueError):
            import_private(export_private(self.prv), kdf="invalid")

    def test_sinha_kdf_sealed_private_key(self):
        pw = generate_passphrase(128)
        sealed = export_private(self.prv, pw, kdf="sinha", **FAST)
        self.assertEqual(import_private(sealed, pw, kdf="sinha", **FAST).d, self.prv.d)
        with self.assertRaises(ValueError):
            import_private(sealed, pw, **FAST)
        with self.assertRaises(ValueError):
            import_private(sealed, "wrong " + pw, kdf="sinha", **FAST)
        with self.assertRaises(ValueError):
            import_private(export_private(self.prv), pw, **FAST)

    @unittest.skipUnless(SCRYPT_AVAILABLE, "hashlib.scrypt unavailable")
    def test_scrypt_sealed_private_key(self):
        pw = generate_passphrase(128)
        sealed = export_private(self.prv, pw, scrypt_logn=15)
        self.assertEqual(import_private(sealed, pw).d, self.prv.d)
        with self.assertRaises(ValueError):
            import_private(sealed, "wrong " + pw)
        with self.assertRaises(ValueError):
            import_private(sealed)
        with self.assertRaises(WeakPasswordError):
            export_private(self.prv, "password123", scrypt_logn=15)
        flat = sealed.replace(" ", "")
        for i in (4, 8, 30, len(flat) // 2, len(flat) - 1):
            with self.assertRaises(ValueError):
                import_private(_flip(flat, i), pw)
        blob = bytearray(_from_letters(flat))
        blob[4] = 40
        with self.assertRaises(ValueError):
            import_private(_to_letters(bytes(blob)), pw)


if __name__ == "__main__":
    unittest.main()
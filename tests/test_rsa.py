"""Tests for sinha.rsa (stdlib unittest).  Run:  python -m unittest discover -s tests -v"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import sinha
from sinha import (
    SinhaRSAError, generate_passphrase, decrypt_pk, encrypt_pk, export_private, export_public,
    generate_keypair, import_private, import_public, key_fingerprint, sign, verify,
)
from sinha.cli import main as cli_main
from sinha.encoding import ALPHABET, _from_letters, _to_letters
from sinha.rsa import SCRYPT_AVAILABLE
from sinha import WeakPasswordError

FAST = dict(logn=8, unsafe_low_cost=True)       # tests only

# os.chmod()/mode bits are Unix-only; NTFS uses ACLs and ignores them.
_POSIX = sys.platform != "win32"


def _flip(text, index):
    """Replace one letter with a different alphabet letter."""
    other = ALPHABET[0] if text[index] != ALPHABET[0] else ALPHABET[1]
    return text[:index] + other + text[index + 1:]


class RSATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.prv = generate_keypair(1024, unsafe_small=True)
        cls.pub2, cls.prv2 = generate_keypair(1024, unsafe_small=True)

    def test_version_exports(self):
        self.assertEqual(sinha.__version__, "1.1.0")
        for name in ("generate_keypair", "encrypt_pk", "decrypt_pk", "sign", "verify"):
            self.assertIn(name, sinha.__all__)

    def test_keysize_policy(self):
        with self.assertRaises(ValueError):
            generate_keypair(1024)                       # below default floor
        with self.assertRaises(ValueError):
            generate_keypair(512, unsafe_small=True)     # below hard floor
        with self.assertRaises(ValueError):
            generate_keypair(2050)                       # not multiple of 16
        self.assertEqual(self.pub.bits, 1024)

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
        for i in (0, 10, len(flat) // 2, len(flat) - 1):  # rsa part, nonce/ct, tag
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
        self.assertNotEqual(sign("m", self.prv), sign("m", self.prv))   # PSS is randomized
        self.assertTrue(verify(b"\x00\x01", sign(b"\x00\x01", self.prv), self.pub))

    def test_key_text_roundtrip_and_checksum(self):
        pub = import_public(export_public(self.pub))
        prv = import_private(export_private(self.prv))
        self.assertEqual((pub.n, prv.d), (self.pub.n, self.prv.d))
        text = export_public(self.pub).replace(" ", "")
        with self.assertRaises(ValueError):
            import_public(_flip(text, 7))
        with self.assertRaises(ValueError):
            import_private(export_public(self.pub))      # wrong key kind
        self.assertNotIn(str(self.prv.d), repr(self.prv))

    @unittest.skipUnless(SCRYPT_AVAILABLE, "hashlib.scrypt unavailable")
    def test_scrypt_sealed_private_key(self):
        pw = generate_passphrase(128)
        sealed = export_private(self.prv, pw, scrypt_logn=15)            # kdf="auto" -> scrypt
        self.assertEqual(import_private(sealed, pw).d, self.prv.d)       # auto-detected
        with self.assertRaises(ValueError):
            import_private(sealed, "wrong " + pw)
        with self.assertRaises(ValueError):
            import_private(sealed)                                       # forgot password
        with self.assertRaises(WeakPasswordError):
            export_private(self.prv, "password123", scrypt_logn=15)
        flat = sealed.replace(" ", "")
        for i in (4, 8, 30, len(flat) // 2, len(flat) - 1):              # header/salt/ct/tag
            with self.assertRaises(ValueError):
                import_private(_flip(flat, i), pw)
        # a hostile file asking for huge memory is refused before any work is done
        blob = bytearray(_from_letters(flat)); blob[4] = 40
        with self.assertRaises(ValueError):
            import_private(_to_letters(bytes(blob)), pw)

    def test_sinha_kdf_sealed_private_key(self):
        pw = generate_passphrase(128)
        sealed = export_private(self.prv, pw, kdf="sinha", **FAST)
        self.assertEqual(import_private(sealed, pw, kdf="sinha", **FAST).d, self.prv.d)
        with self.assertRaises(ValueError):          # auto never guesses into the slow KDF
            import_private(sealed, pw, **FAST)
        with self.assertRaises(ValueError):
            import_private(sealed, "wrong " + pw, kdf="sinha", **FAST)
        with self.assertRaises(ValueError):
            import_private(export_private(self.prv), pw, **FAST)         # plain file + -p: fail fast

    def test_fingerprint_stable_and_distinct(self):
        self.assertEqual(key_fingerprint(self.pub), key_fingerprint(import_public(export_public(self.pub))))
        self.assertNotEqual(key_fingerprint(self.pub), key_fingerprint(self.pub2))


class CLITests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(list(argv))
        return code, out.getvalue().strip(), err.getvalue()

    def test_full_flow(self):
        with tempfile.TemporaryDirectory() as d:
            pub, prv = os.path.join(d, "a.pub"), os.path.join(d, "a.key")
            code, out, err = self.run_cli("rsa", "keygen", "--bits", "1024", "--unsafe-small",
                                          "--pub-out", pub, "--priv-out", prv)
            self.assertEqual(code, 0, err)
            self.assertIn("UNENCRYPTED", err)
            # 0600 enforcement is POSIX-only; NTFS ignores Unix mode bits (uses ACLs).
            if _POSIX:
                self.assertEqual(os.stat(prv).st_mode & 0o777, 0o600)

            code, _, err = self.run_cli("rsa", "keygen", "--bits", "1024", "--unsafe-small",
                                        "--pub-out", pub, "--priv-out", prv)
            self.assertEqual(code, 1)                    # refuses to overwrite

            code, token, _ = self.run_cli("rsa", "encrypt", "--pub", pub, "--text", "hello සිංහල")
            self.assertEqual(code, 0)
            code, plain, _ = self.run_cli("rsa", "decrypt", "--priv", prv, "--text", token)
            self.assertEqual((code, plain), (0, "hello සිංහල"))

            code, sig, _ = self.run_cli("rsa", "sign", "--priv", prv, "--text", "msg")
            self.assertEqual(code, 0)
            self.assertEqual(self.run_cli("rsa", "verify", "--pub", pub, "--sig", sig, "--text", "msg")[:2], (0, "True"))
            self.assertEqual(self.run_cli("rsa", "verify", "--pub", pub, "--sig", sig, "--text", "other")[:2], (1, "False"))
            self.assertEqual(self.run_cli("rsa", "fingerprint", "--pub", pub)[0], 0)

    def _protected_flow(self, name, *extra, use=()):
        with tempfile.TemporaryDirectory() as d:
            pub, prv = os.path.join(d, name + ".pub"), os.path.join(d, name + ".key")
            pw = generate_passphrase(128)
            code, _, err = self.run_cli("rsa", "keygen", "--bits", "1024", "--unsafe-small",
                                        "--pub-out", pub, "--priv-out", prv, "-p", pw, *extra)
            self.assertEqual(code, 0, err)
            self.assertNotIn("UNENCRYPTED", err)
            code, token, _ = self.run_cli("rsa", "encrypt", "--pub", pub, "--text", "hi")
            code, plain, _ = self.run_cli("rsa", "decrypt", "--priv", prv, "--text", token, "-p", pw, *use)
            self.assertEqual((code, plain), (0, "hi"))
            code, sig, _ = self.run_cli("rsa", "sign", "--priv", prv, "--text", "m", "-p", pw, *use)
            self.assertEqual(code, 0)
            self.assertEqual(self.run_cli("rsa", "verify", "--pub", pub, "--sig", sig, "--text", "m")[0], 0)
            code, _, _ = self.run_cli("rsa", "decrypt", "--priv", prv, "--text", token, "-p", "nope", *use)
            self.assertEqual(code, 1)

    @unittest.skipUnless(SCRYPT_AVAILABLE, "hashlib.scrypt unavailable")
    def test_protected_key_via_cli_scrypt(self):
        self._protected_flow("s", "--scrypt-logn", "15")

    def test_protected_key_via_cli_sinha_kdf(self):
        cost = ("--kdf", "sinha", "--logn", "8", "--unsafe-low-cost")
        self._protected_flow("k", *cost, use=cost)   # same cost needed to open


if __name__ == "__main__":
    unittest.main()
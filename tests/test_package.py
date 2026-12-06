"""Merged package exports, PEP 561, and version tests."""

import pathlib
import typing
import unittest

import sinha
import sinha.cipher
import sinha.core
import sinha.encoding
import sinha.hashing
import sinha.jwt
import sinha.kdf
import sinha.rsa


class PackageApiTests(unittest.TestCase):
    def test_version_and_exports_match_top_level(self):
        self.assertEqual(sinha.__version__, "1.2.0")
        self.assertIs(sinha.core.perm, sinha.perm)
        self.assertIs(sinha.encoding.generate_key, sinha.generate_key)
        self.assertIs(sinha.kdf.derive_key, sinha.derive_key)
        self.assertIs(sinha.cipher.SinhaCipher, sinha.SinhaCipher)
        self.assertIs(sinha.hashing.SinhaHash, sinha.SinhaHash)
        self.assertEqual(sinha.M64, (1 << 64) - 1)

        excluded = {"SCRYPT_AVAILABLE", "MIN_BITS"}
        user_facing = set(sinha.rsa.__all__) - excluded
        self.assertEqual(user_facing - set(sinha.__all__), set())
        for name in user_facing:
            self.assertIs(getattr(sinha, name), getattr(sinha.rsa, name), msg=name)

        self.assertEqual(sinha.MIN_BITS, 64)
        self.assertEqual(sinha.rsa.MIN_BITS, 2048)
        self.assertTrue(hasattr(sinha.jwt, "encode"))
        self.assertTrue(hasattr(sinha.jwt, "decode"))

    def test_pep561_py_typed_and_annotations(self):
        pkg_root = pathlib.Path(sinha.__file__).resolve().parent
        self.assertTrue((pkg_root / "py.typed").is_file())
        for fn in (sinha.encrypt, sinha.decrypt, sinha.sinha_hash, sinha.generate_keypair, sinha.jwt.encode, sinha.jwt.decode):
            hints = typing.get_type_hints(fn)
            self.assertIn("return", hints)


if __name__ == "__main__":
    unittest.main()
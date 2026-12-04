"""Tests for the sinha CLI commands."""

import contextlib
import io
import os
import tempfile
import unittest

from sinha.cli import main


def _run_cli(args, stdin_text=None):
    stdout = io.StringIO()
    stderr = io.StringIO()
    old_stdin = None
    if stdin_text is not None:
        import sys
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(stdin_text)
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(args)
    finally:
        if old_stdin is not None:
            import sys
            sys.stdin = old_stdin
    return code, stdout.getvalue().strip(), stderr.getvalue().strip()


class CliTests(unittest.TestCase):
    def test_keygen_and_encrypt_decrypt_key_mode(self):
        code, key, err = _run_cli(["keygen"])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(key.replace(" ", "")), 44)

        code, ct, err = _run_cli(["encrypt", "ආයුබෝවන්", "-k", key])
        self.assertEqual(code, 0, err)

        code, pt, err = _run_cli(["decrypt", ct, "-k", key])
        self.assertEqual(code, 0, err)
        self.assertEqual(pt, "ආයුබෝවන්")

    def test_passphrase_and_password_mode(self):
        code, pp, _ = _run_cli(["passphrase", "--bits", "128"])
        self.assertEqual(code, 0)

        code, _, err = _run_cli(["encrypt", "hello", "-p", "weak", "--logn", "8", "--unsafe-low-cost"])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)

        code, ct, err = _run_cli(["encrypt", "hello", "-p", pp, "--logn", "8", "--unsafe-low-cost"])
        self.assertEqual(code, 0, err)

        code, pt, err = _run_cli(["decrypt", ct, "-p", pp, "--logn", "8", "--unsafe-low-cost"])
        self.assertEqual(code, 0, err)
        self.assertEqual(pt, "hello")

    def test_file_encrypt_decrypt_and_key_file(self):
        code, key, _ = _run_cli(["keygen"])
        self.assertEqual(code, 0)
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "key.txt")
            src_path = os.path.join(tmp, "plain.bin")
            ct_path = os.path.join(tmp, "cipher.txt")
            out_path = os.path.join(tmp, "out.bin")
            with open(key_path, "w", encoding="utf-8") as f:
                f.write(key)
            with open(src_path, "wb") as f:
                f.write(b"\x00\x01sinha-bytes")

            code, _, err = _run_cli(["encrypt", "-f", src_path, "--key-file", key_path, "-o", ct_path])
            self.assertEqual(code, 0, err)

            code, _, err = _run_cli(["decrypt", "-f", ct_path, "--key-file", key_path, "--bytes", "-o", out_path])
            self.assertEqual(code, 0, err)
            with open(out_path, "rb") as f:
                self.assertEqual(f.read(), b"\x00\x01sinha-bytes")

    def test_hash_fingerprint_mac_and_verify(self):
        code, digest, _ = _run_cli(["hash", "hello", "--group", "8"])
        self.assertEqual(code, 0)
        self.assertEqual(len(digest.replace(" ", "")), 43)

        code, fp, _ = _run_cli(["fingerprint", "ishan"])
        self.assertEqual(code, 0)
        self.assertEqual(len(fp), 8)

        code, tag, _ = _run_cli(["mac", "k1", "msg"])
        self.assertEqual(code, 0)

        code, out, _ = _run_cli(["mac-verify", "k1", tag, "msg"])
        self.assertEqual((code, out), (0, "True"))

        code, out, _ = _run_cli(["mac-verify", "k2", tag, "msg"])
        self.assertEqual((code, out), (1, "False"))

    def test_hash_auto_file_hash_file_and_hash_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = os.path.join(tmp, "sample.py")
            with open(sample, "wb") as f:
                f.write(b"print('sinha')\n")

            code_flag, digest_flag, err = _run_cli(["hash", "-f", sample, "--group", "8"])
            self.assertEqual(code_flag, 0, err)

            code_pos, digest_pos, err = _run_cli(["hash", sample, "--group", "8"])
            self.assertEqual(code_pos, 0, err)
            self.assertEqual(digest_pos, digest_flag)

            code_hf, digest_hf, err = _run_cli(["hash-file", sample, "--group", "8"])
            self.assertEqual(code_hf, 0, err)
            self.assertEqual(digest_hf, digest_flag)

            code_text, digest_text, err = _run_cli(["hash", "--text", sample, "--group", "8"])
            self.assertEqual(code_text, 0, err)
            self.assertNotEqual(digest_text, digest_flag)

            code_miss, _, err_miss = _run_cli(["hash-file", sample + "missing"])
            self.assertEqual(code_miss, 1)
            self.assertIn("error:", err_miss)

            code_v1, out_v1, _ = _run_cli(["hash-verify", digest_flag, sample])
            self.assertEqual((code_v1, out_v1), (0, "True"))

            code_v2, out_v2, _ = _run_cli(["hash-verify", digest_flag.replace(" ", ""), "-f", sample])
            self.assertEqual((code_v2, out_v2), (0, "True"))

            code_bad, out_bad, _ = _run_cli(["hash-verify", digest_flag, "wrong text"])
            self.assertEqual((code_bad, out_bad), (1, "False"))

    def test_roll_check_password_kdf_and_smoke(self):
        code, out, _ = _run_cli(["roll", "--seed", "demo", "hash", "abc"])
        self.assertEqual(code, 0)
        self.assertTrue(out.isdigit())

        code, out, _ = _run_cli(["roll", "--seed", "demo", "bucket", "abc", "--buckets", "16"])
        self.assertEqual(code, 0)
        self.assertLess(int(out), 16)

        code, out, _ = _run_cli(["roll", "--seed", "demo", "find", "abcabc", "abc"])
        self.assertEqual((code, out), (0, "[0, 3]"))

        code, coded, _ = _run_cli(["check", "encode", "කඛගඝඞඅආ"])
        self.assertEqual(code, 0)
        code, ok, _ = _run_cli(["check", "verify", coded])
        self.assertEqual((code, ok), (0, "True"))

        typo = coded[:2] + ("අ" if coded[2] != "අ" else "ආ") + coded[3:]
        code, fixed, _ = _run_cli(["check", "correct", typo])
        self.assertEqual(code, 0)
        self.assertIn(coded, fixed)

        code, pw_info, _ = _run_cli(["password", "check", "MySecret123!"])
        self.assertEqual(code, 0)
        self.assertIn("entropy:", pw_info)

        code, cal, _ = _run_cli(["kdf", "calibrate", "--seconds", "0.1"])
        self.assertEqual(code, 0)
        self.assertIn("logn=", cal)

        code, derived, _ = _run_cli(["kdf", "derive", "pw", "salt", "--logn", "8", "--passes", "1"])
        self.assertEqual(code, 0)
        self.assertEqual(len(derived), 64)

        code, smoke_out, _ = _run_cli(["smoke"])
        self.assertEqual(code, 0)
        self.assertIn("All functions OK", smoke_out)


if __name__ == "__main__":
    unittest.main()

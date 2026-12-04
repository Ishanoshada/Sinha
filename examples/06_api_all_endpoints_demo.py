"""Example 06: Full REST API Client Calling Every Endpoint on https://sinha.ishanoshada.com/.

Demonstrates the complete CSRF cookie + X-CSRF-Token session flow and exercises
all 27 GET and POST endpoints exposed by the Sinha Web Flask API.

Usage:
    python examples/06_api_all_endpoints_demo.py
    SINHA_API_BASE=http://127.0.0.1:5000 python examples/06_api_all_endpoints_demo.py
"""

import io
import os

import requests

BASE_URL = os.environ.get("SINHA_API_BASE", "https://sinha.ishanoshada.com").rstrip("/")


class SinhaApiClient:
    """Thin requests.Session wrapper that manages Sinha CSRF session cookies."""

    def __init__(self, base_url=BASE_URL, timeout=20):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.csrf_token = None

    def init_csrf(self):
        res = self.session.get(f"{self.base_url}/api/csrf-token", timeout=self.timeout)
        res.raise_for_status()
        self.csrf_token = res.json()["csrf_token"]
        return self.csrf_token

    def get_json(self, path):
        res = self.session.get(f"{self.base_url}{path}", timeout=self.timeout)
        res.raise_for_status()
        return res.json()

    def post_json(self, path, payload=None):
        if not self.csrf_token:
            self.init_csrf()
        res = self.session.post(
            f"{self.base_url}{path}",
            json=payload or {},
            headers={"X-CSRF-Token": self.csrf_token},
            timeout=self.timeout,
        )
        res.raise_for_status()
        return res.json()

    def post_file(self, path, filename, raw_bytes, form_fields=None, expect_json=False):
        if not self.csrf_token:
            self.init_csrf()
        res = self.session.post(
            f"{self.base_url}{path}",
            files={"file": (filename, io.BytesIO(raw_bytes))},
            data=form_fields or {},
            headers={"X-CSRF-Token": self.csrf_token},
            timeout=self.timeout,
        )
        res.raise_for_status()
        return res.json() if expect_json else res.content


def main():
    api = SinhaApiClient()

    # 1. Discovery & CSRF endpoints
    health = api.get_json("/health")
    info = api.get_json("/api/info")
    docs = api.get_json("/api/docs")
    csrf = api.init_csrf()
    print(f"Health: {health['status']} | Version: {info['version']} | Endpoints: {len(docs['endpoints'])}")
    assert len(csrf) > 10

    # 2. Keygen, Passphrase, Password Check & Crack Time
    key = api.post_json("/api/keygen", {"group": 11})["key"]
    phrase = api.post_json("/api/passphrase", {"bits": 128, "per_word": 3})["passphrase"]
    pw_info = api.post_json("/api/password/check", {"password": phrase})
    crack = api.post_json("/api/password/crack-time", {"bits": 128, "guesses_per_sec": 1e10})
    assert pw_info["meets_minimum"] is True
    print("Keygen:", key)
    print("Crack time (128 bits @ 1e10/s):", crack["crack_time"])

    # 3. Encrypt & Decrypt (Key, Password, Dual)
    ct_key = api.post_json("/api/encrypt", {
        "mode": "key", "key": key, "plaintext": "ආයුබෝවන්, Hello!"
    })["ciphertext"]
    pt_key = api.post_json("/api/decrypt", {
        "mode": "key", "key": key, "ciphertext": ct_key
    })["plaintext"]
    assert pt_key == "ආයුබෝවන්, Hello!"

    ct_dual = api.post_json("/api/encrypt", {
        "mode": "dual", "key": key, "password": phrase,
        "plaintext": "dual-api-secret", "logn": 8, "passes": 1, "unsafe_low_cost": True
    })["ciphertext"]
    pt_dual = api.post_json("/api/decrypt", {
        "mode": "dual", "key": key, "password": phrase,
        "ciphertext": ct_dual, "logn": 8, "passes": 1, "unsafe_low_cost": True
    })["plaintext"]
    assert pt_dual == "dual-api-secret"
    print("Encrypt/Decrypt (Key & Dual) OK")

    # 4. File Encrypt, Decrypt & Hash
    sample_bytes = b"\x00\x01sinha-api-file-payload\xff"
    enc_file_bytes = api.post_file(
        "/api/encrypt-file", "secret.bin", sample_bytes, {"mode": "key", "key": key}
    )
    dec_file_bytes = api.post_file(
        "/api/decrypt-file", "secret.bin.sinha.txt", enc_file_bytes, {"mode": "key", "key": key}
    )
    assert dec_file_bytes == sample_bytes

    file_hash = api.post_file(
        "/api/hash-file", "secret.bin", sample_bytes, {"letters": "43", "group": "8"}, expect_json=True
    )
    print("File encrypt/decrypt & hash OK:", file_hash["fingerprint"])

    # 5. Hash, Hash Verify, Fingerprint, MAC & MAC Verify
    h = api.post_json("/api/hash", {"text": "ශ්‍රී ලංකා", "letters": 43, "group": 8})
    hv = api.post_json("/api/hash-verify", {"text": "ශ්‍රී ලංකා", "hash": h["hash"]})
    fp = api.post_json("/api/fingerprint", {"text": "ishan", "letters": 8})
    assert hv["valid"] is True and len(fp["fingerprint"]) == 8

    mac_tag = api.post_json("/api/mac", {"key": "api-secret", "text": "hello", "letters": 22})["mac"]
    mac_ok = api.post_json("/api/mac-verify", {
        "key": "api-secret", "text": "hello", "tag": mac_tag, "letters": 22
    })["valid"]
    assert mac_ok is True
    print("Hash, Hash-Verify, Fingerprint, MAC & MAC-Verify OK")

    # 6. Rolling Hash (hash, bucket, find)
    rh = api.post_json("/api/roll/hash", {"seed": "demo", "text": "key-1", "buckets": 1024})
    rb = api.post_json("/api/roll/bucket", {"seed": "demo", "text": "key-1", "buckets": 1024})
    rf = api.post_json("/api/roll/find", {
        "seed": "demo", "text": "ශ්‍රී ලංකාව ශ්‍රී ලංකා", "pattern": "ශ්‍රී ලංකා"
    })
    assert rh["bucket"] == rb["bucket"] and rf["positions"] == [0, 12]
    print("SinhaRoll hash, bucket, find OK:", rf["positions"])

    # 7. GF(2^6) Check Letters, Encode, Verify & Correct
    chk = api.post_json("/api/check/letters", {"text": "කඛගඝඞඅආ"})["check"]
    encoded = api.post_json("/api/check/encode", {"text": "කඛගඝඞඅආ"})["encoded"]
    assert encoded.endswith(chk)
    assert api.post_json("/api/check/verify", {"text": encoded})["valid"] is True
    typo = encoded[:2] + ("අ" if encoded[2] != "අ" else "ආ") + encoded[3:]
    corrected = api.post_json("/api/check/correct", {"text": typo})
    assert corrected["corrected"] == encoded
    print("GF(2^6) letters, encode, verify, correct OK:", corrected["status"])

    # 8. ROMix KDF Derive & Sponge XOF
    kdf = api.post_json("/api/kdf/derive", {
        "password": phrase, "salt": "demo-salt", "logn": 8, "passes": 1
    })
    xof_out = api.post_json("/api/xof", {"data": "hello", "outlen": 32, "domain": 8})
    assert len(kdf["key_hex"]) == 64 and len(xof_out["hex"]) == 64
    print("KDF derive & XOF OK")
    print("All 27 Sinha Web API endpoints succeeded.")


if __name__ == "__main__":
    main()

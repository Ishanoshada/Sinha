"""Example 09: SinhaRSA REST API Demo against https://sinha.ishanoshada.com/.

Demonstrates calling all 6 Sinha v1.1.1 RSA endpoints via requests.Session():
  - POST /api/rsa/keygen      (scrypt-sealed & sinha-ROMix-sealed keypairs)
  - POST /api/rsa/fingerprint (public key fingerprint & modulus bits)
  - POST /api/rsa/encrypt     (RSA-OAEP + Sinha AEAD hybrid encryption)
  - POST /api/rsa/decrypt     (decryption with sealed private key)
  - POST /api/rsa/sign        (RSA-PSS signature generation)
  - POST /api/rsa/verify      (RSA-PSS signature verification)

Usage:
    python examples/09_api_rsa_endpoints_demo.py
    SINHA_API_BASE=http://127.0.0.1:5000 python examples/09_api_rsa_endpoints_demo.py
"""

import os

import requests

BASE_URL = os.environ.get("SINHA_API_BASE", "https://sinha.ishanoshada.com").rstrip("/")


def init_api_session(base_url=BASE_URL):
    sess = requests.Session()
    csrf = sess.get(f"{base_url}/api/csrf-token", timeout=20).json()["csrf_token"]
    return sess, {"X-CSRF-Token": csrf}


def main():
    sess, headers = init_api_session()

    # 1. Generate a strong passphrase via API
    pp = sess.post(
        f"{BASE_URL}/api/passphrase",
        json={"bits": 128, "per_word": 3},
        headers=headers,
        timeout=20,
    ).json()["passphrase"]

    # 2. Generate a 2048-bit RSA keypair sealed with default scrypt
    kg = sess.post(
        f"{BASE_URL}/api/rsa/keygen",
        json={"bits": 2048, "password": pp, "kdf": "auto"},
        headers=headers,
        timeout=30,
    )
    kg.raise_for_status()
    kg_data = kg.json()
    pub = kg_data["public_key"]
    priv = kg_data["private_key"]
    print(f"[1] Generated {kg_data['bits']}-bit RSA keypair (sealed={kg_data['sealed']})")

    # 3. Verify public key fingerprint
    fp_res = sess.post(
        f"{BASE_URL}/api/rsa/fingerprint",
        json={"public_key": pub, "letters": 16, "group": 4},
        headers=headers,
        timeout=20,
    ).json()
    assert fp_res["fingerprint"] == kg_data["fingerprint"]
    print("[2] Public key fingerprint:", fp_res["fingerprint"])

    # 4. Hybrid encrypt & decrypt using scrypt-sealed private key (kdf="auto")
    enc = sess.post(
        f"{BASE_URL}/api/rsa/encrypt",
        json={"public_key": pub, "plaintext": "ආයුබෝවන්, SinhaRSA API!"},
        headers=headers,
        timeout=20,
    ).json()
    dec = sess.post(
        f"{BASE_URL}/api/rsa/decrypt",
        json={"private_key": priv, "ciphertext": enc["ciphertext"], "password": pp},
        headers=headers,
        timeout=20,
    ).json()
    assert dec["plaintext"] == "ආයුබෝවන්, SinhaRSA API!"
    print("[3] RSA-OAEP + AEAD decrypted:", dec["plaintext"])

    # 5. Sign & verify using RSA-PSS
    msg = "pay 100 LKR to ISHAN"
    sig = sess.post(
        f"{BASE_URL}/api/rsa/sign",
        json={"private_key": priv, "message": msg, "password": pp},
        headers=headers,
        timeout=20,
    ).json()["signature"]

    v_ok = sess.post(
        f"{BASE_URL}/api/rsa/verify",
        json={"public_key": pub, "message": msg, "signature": sig},
        headers=headers,
        timeout=20,
    ).json()["valid"]
    v_bad = sess.post(
        f"{BASE_URL}/api/rsa/verify",
        json={"public_key": pub, "message": "pay 999 LKR to ATTACKER", "signature": sig},
        headers=headers,
        timeout=20,
    ).json()["valid"]
    assert v_ok is True and v_bad is False
    print("[4] RSA-PSS signature verified (valid=True, forged=False)")

    # 6. Also show kdf="sinha" (ROMix) private-key sealing & explicit unlock params
    kg_sinha = sess.post(
        f"{BASE_URL}/api/rsa/keygen",
        json={
            "bits": 1024,
            "unsafe_small": True,
            "password": pp,
            "kdf": "sinha",
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        headers=headers,
        timeout=30,
    ).json()
    ct_sinha = sess.post(
        f"{BASE_URL}/api/rsa/encrypt",
        json={"public_key": kg_sinha["public_key"], "plaintext": "sinha-kdf-rsa-ok"},
        headers=headers,
        timeout=20,
    ).json()["ciphertext"]
    pt_sinha = sess.post(
        f"{BASE_URL}/api/rsa/decrypt",
        json={
            "private_key": kg_sinha["private_key"],
            "ciphertext": ct_sinha,
            "password": pp,
            "kdf": "sinha",
            "logn": 8,
            "passes": 1,
            "unsafe_low_cost": True,
        },
        headers=headers,
        timeout=20,
    ).json()["plaintext"]
    assert pt_sinha == "sinha-kdf-rsa-ok"
    print("[5] Sinha-ROMix sealed RSA key flow OK")


if __name__ == "__main__":
    main()

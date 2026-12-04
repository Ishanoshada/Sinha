"""Example 07: Remote Banking Login & Encrypted Transfer Workflow via Sinha Web API.

Simulates a client application calling https://sinha.ishanoshada.com/ to:
1. Check password entropy & derive a salted user auth key (/api/password/check, /api/kdf/derive)
2. Issue and verify a MAC-authenticated session token (/api/mac, /api/mac-verify)
3. Encrypt, hash-verify, and decrypt a bank wire payload (/api/keygen, /api/encrypt, /api/hash, /api/hash-verify, /api/decrypt)
4. Seal and recover a binary account statement (/api/encrypt-file, /api/decrypt-file)

Usage:
    python examples/07_api_banking_login_workflow.py
    SINHA_API_BASE=http://127.0.0.1:5000 python examples/07_api_banking_login_workflow.py
"""

import hmac
import io
import json
import os

import requests

BASE_URL = os.environ.get("SINHA_API_BASE", "https://sinha.ishanoshada.com").rstrip("/")


def make_session(base_url):
    sess = requests.Session()
    csrf = sess.get(f"{base_url}/api/csrf-token", timeout=20).json()["csrf_token"]
    return sess, {"X-CSRF-Token": csrf}


def main():
    sess, headers = make_session(BASE_URL)

    # Step 1: Generate passphrase & verify strength via API
    pp = sess.post(
        f"{BASE_URL}/api/passphrase",
        json={"bits": 128, "per_word": 3},
        headers=headers,
        timeout=20,
    ).json()["passphrase"]

    strength = sess.post(
        f"{BASE_URL}/api/password/check",
        json={"password": pp},
        headers=headers,
        timeout=20,
    ).json()
    assert strength["meets_minimum"] is True
    print(f"[1] Passphrase strength: {strength['entropy_bits']} bits (offline: {strength['crack_time_offline']})")

    # Step 2: Derive salted login verifier & verify user login
    salt = os.urandom(16).hex()
    stored_hex = sess.post(
        f"{BASE_URL}/api/kdf/derive",
        json={"password": pp, "salt": salt, "logn": 8, "passes": 1},
        headers=headers,
        timeout=20,
    ).json()["key_hex"]

    login_hex = sess.post(
        f"{BASE_URL}/api/kdf/derive",
        json={"password": pp, "salt": salt, "logn": 8, "passes": 1},
        headers=headers,
        timeout=20,
    ).json()["key_hex"]
    assert hmac.compare_digest(stored_hex, login_hex)

    # Step 3: Issue & verify MAC session token
    mac_key = sess.post(f"{BASE_URL}/api/keygen", json={}, headers=headers, timeout=20).json()["key"]
    claims = json.dumps({"user": "nimal", "role": "treasury"}, separators=(",", ":"))
    session_tag = sess.post(
        f"{BASE_URL}/api/mac",
        json={"key": mac_key, "text": claims, "letters": 22},
        headers=headers,
        timeout=20,
    ).json()["mac"]
    assert sess.post(
        f"{BASE_URL}/api/mac-verify",
        json={"key": mac_key, "text": claims, "tag": session_tag, "letters": 22},
        headers=headers,
        timeout=20,
    ).json()["valid"] is True
    print("[2] Login & MAC session token verified.")

    # Step 4: Encrypt wire transfer + hash verification
    vault_key = sess.post(f"{BASE_URL}/api/keygen", json={"group": 11}, headers=headers, timeout=20).json()["key"]
    transfer_json = json.dumps({
        "tx": "WIRE-2026-881",
        "from": "ACCT-1001",
        "to": "ACCT-2099",
        "amount_lkr": 150000.00,
    })
    ct = sess.post(
        f"{BASE_URL}/api/encrypt",
        json={"mode": "key", "key": vault_key, "plaintext": transfer_json},
        headers=headers,
        timeout=20,
    ).json()["ciphertext"]

    ct_hash = sess.post(
        f"{BASE_URL}/api/hash",
        json={"text": ct, "letters": 43, "group": 8},
        headers=headers,
        timeout=20,
    ).json()["hash"]

    assert sess.post(
        f"{BASE_URL}/api/hash-verify",
        json={"text": ct, "hash": ct_hash},
        headers=headers,
        timeout=20,
    ).json()["valid"] is True

    recovered = sess.post(
        f"{BASE_URL}/api/decrypt",
        json={"mode": "key", "key": vault_key, "ciphertext": ct},
        headers=headers,
        timeout=20,
    ).json()["plaintext"]
    assert json.loads(recovered)["tx"] == "WIRE-2026-881"
    print("[3] Encrypted transfer verified & decrypted:", recovered)

    # Step 5: Encrypt & decrypt statement file via File Vault API
    statement_csv = b"tx_id,amount_lkr\nWIRE-2026-881,150000.00\n"
    enc_res = sess.post(
        f"{BASE_URL}/api/encrypt-file",
        files={"file": ("statement.csv", io.BytesIO(statement_csv))},
        data={"mode": "key", "key": vault_key},
        headers=headers,
        timeout=20,
    )
    enc_res.raise_for_status()

    dec_res = sess.post(
        f"{BASE_URL}/api/decrypt-file",
        files={"file": ("statement.csv.sinha.txt", io.BytesIO(enc_res.content))},
        data={"mode": "key", "key": vault_key},
        headers=headers,
        timeout=20,
    )
    dec_res.raise_for_status()
    assert dec_res.content == statement_csv
    print("[4] Statement file encrypted & decrypted cleanly.")


if __name__ == "__main__":
    main()

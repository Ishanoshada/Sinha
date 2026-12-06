"""Example 08: RSA-OAEP Hybrid Encryption, RSA-PSS Signatures & Sealed Keys (sinha v1.1.1).

Demonstrates:
- Generating 2048-bit RSA keypairs with generate_keypair()
- Exporting/importing Sinhala-encoded public keys and computing key_fingerprint()
- Sealing private keys with default scrypt (SKS1) and pure-Python Sinha ROMix (kdf="sinha")
- Hybrid RSA-OAEP + Sinha duplex AEAD encryption/decryption (encrypt_pk, decrypt_pk)
- RSA-PSS signing and verification (sign, verify) with tamper/forgery rejection
"""

from sinha import (
    ALPHABET,
    SinhaRSAError,
    decrypt_pk,
    encrypt_pk,
    export_private,
    export_public,
    generate_keypair,
    generate_passphrase,
    import_private,
    import_public,
    key_fingerprint,
    sign,
    verify,
)


def main():
    # 1. Generate 2048-bit RSA keypair and inspect Sinhala fingerprint
    public, private = generate_keypair(2048)
    pub_text = export_public(public)
    fp = key_fingerprint(public)
    print("Public key fingerprint:", fp)
    assert key_fingerprint(import_public(pub_text)) == fp

    # 2. Seal private key with default scrypt (SKS1) and round-trip import
    passphrase = generate_passphrase(128)
    priv_scrypt = export_private(private, password=passphrase)
    priv_loaded = import_private(priv_scrypt, password=passphrase)
    print("scrypt-sealed private key length (chars):", len(priv_scrypt))

    # Wrong password is rejected
    try:
        import_private(priv_scrypt, password="wrong-passphrase")
        raise AssertionError("Expected ValueError for wrong password")
    except ValueError as err:
        print("Wrong scrypt password rejected:", err)

    # 3. Seal private key with pure-Sinha ROMix (kdf="sinha")
    priv_sinha = export_private(
        private,
        password=passphrase,
        kdf="sinha",
        logn=8,
        passes=1,
        unsafe_low_cost=True,
    )
    priv_sinha_loaded = import_private(
        priv_sinha,
        password=passphrase,
        kdf="sinha",
        logn=8,
        passes=1,
        unsafe_low_cost=True,
    )

    # 4. Hybrid RSA-OAEP + Sinha AEAD encryption (UTF-8 & raw bytes)
    ct_text = encrypt_pk("ආයුබෝවන්, SinhaRSA v1.1.1!", import_public(pub_text))
    assert decrypt_pk(ct_text, priv_loaded) == "ආයුබෝවන්, SinhaRSA v1.1.1!"

    raw_payload = b"\x00\x01binary-rsa-payload-\xff"
    ct_bytes = encrypt_pk(raw_payload, public)
    assert decrypt_pk(ct_bytes, priv_sinha_loaded, as_str=False) == raw_payload
    print("Hybrid RSA-OAEP + AEAD encryption/decryption OK")

    # Tampered ciphertext raises uniform SinhaRSAError
    bad_ct = ct_text[:-1] + ALPHABET[(ALPHABET.index(ct_text[-1]) + 1) % 64]
    try:
        decrypt_pk(bad_ct, priv_loaded)
        raise AssertionError("Expected SinhaRSAError")
    except SinhaRSAError as err:
        print("Tampered RSA ciphertext rejected:", err)

    # 5. RSA-PSS digital signature & verification
    message = "Authorize wire transfer: 75000 LKR"
    sig = sign(message, priv_loaded)
    assert verify(message, sig, public) is True
    assert verify("Authorize wire transfer: 99999 LKR", sig, public) is False
    print("RSA-PSS sign & verify OK")


if __name__ == "__main__":
    main()

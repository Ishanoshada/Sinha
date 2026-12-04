"""Example 05: Multi-Mode Sealed Secrets, Subkey XOF & KDF Calibration.

Demonstrates:
- Comparing Key, Password, and Dual (Password + Key) encryption modes
- WeakPasswordError enforcement & pronounceable passphrase generation
- Domain-separated subkey derivation using xof()
- KDF cost calibration via calibrate()
"""

from sinha import (
    WeakPasswordError,
    calibrate,
    decrypt,
    encrypt,
    generate_key,
    generate_passphrase,
    xof,
)


def derive_subkey_hex(master_seed, purpose_label, outlen=32):
    """Derive independent subkeys using domain-separated sponge XOF."""
    return xof(master_seed + b"|" + purpose_label.encode("utf-8"), outlen, domain=21).hex()


def main():
    # 1. Key mode (instant 256-bit key)
    key = generate_key()
    ct_key = encrypt("key-only secret", key=key)
    assert decrypt(ct_key, key=key) == "key-only secret"

    # 2. Password mode enforces MIN_BITS = 64 unless allow_weak=True
    try:
        encrypt("secret", password="123456", logn=8, unsafe_low_cost=True)
    except WeakPasswordError as err:
        print("Weak password blocked:", err)

    passphrase = generate_passphrase(bits=128)
    ct_pw = encrypt("password secret", password=passphrase, logn=8, unsafe_low_cost=True)
    assert decrypt(ct_pw, password=passphrase, logn=8, unsafe_low_cost=True) == "password secret"

    # 3. Dual mode requires BOTH password and 44-letter key
    ct_dual = encrypt(
        "dual-factor secret",
        password=passphrase,
        key=key,
        logn=8,
        passes=1,
        unsafe_low_cost=True,
    )
    assert decrypt(
        ct_dual,
        password=passphrase,
        key=key,
        logn=8,
        passes=1,
        unsafe_low_cost=True,
    ) == "dual-factor secret"

    # Wrong mode or missing second factor fails authentication
    try:
        decrypt(ct_dual, key=key, logn=8, unsafe_low_cost=True)
    except ValueError as err:
        print("Missing second factor rejected:", err)

    # 4. Domain-separated subkey derivation & KDF calibration
    master_seed = xof(b"root-entropy-material", 32, domain=20)
    k_enc = derive_subkey_hex(master_seed, "db-encryption")
    k_mac = derive_subkey_hex(master_seed, "audit-mac")
    assert k_enc != k_mac
    print("Subkey db-encryption:", k_enc[:24] + "...")
    print("Subkey audit-mac    :", k_mac[:24] + "...")

    rec_logn, rec_passes = calibrate(seconds=0.1)
    print(f"Calibrated KDF params: logn={rec_logn}, passes={rec_passes}")


if __name__ == "__main__":
    main()

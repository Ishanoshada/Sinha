"""Example 03: Encrypted Binary File Vault & GF(2^6) Typo-Resilient Key Backup.

Demonstrates:
- Encrypting raw binary payloads with encrypt() and decrypt(..., as_str=False)
- Verifying file integrity using sinha_hash()
- Splitting a 44-letter Sinhala key into 22-letter chunks protected by GF(2^6) check letters
- Automatically detecting and fixing a 1-letter transcription typo via correct_check()
"""

from sinha import (
    ALPHABET,
    correct_check,
    decrypt,
    encrypt,
    generate_key,
    sinha_hash,
    verify_check,
    with_check,
)


def encode_key_backup(key):
    """Split a 44-letter key into two 22-letter segments, each with 2 GF(2^6) check letters."""
    raw_letters = "".join(key.split())
    assert len(raw_letters) == 44
    return [with_check(raw_letters[:22]), with_check(raw_letters[22:])]


def recover_key_backup(segments):
    """Verify and single-typo-correct backed up Sinhala key segments."""
    recovered = []
    for seg in segments:
        fixed, status = correct_check(seg)
        if status == "uncorrectable" or not verify_check(fixed):
            raise ValueError("Key segment has uncorrectable errors")
        recovered.append(fixed[:-2])
    return "".join(recovered)


def main():
    master_key = generate_key(group=11)
    binary_file = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR-demo-binary-payload-\xff\x00"
    original_digest = sinha_hash(binary_file)

    # 1. Encrypt binary file payload
    encrypted_blob = encrypt(binary_file, key=master_key, group=8)
    print("Encrypted file length (chars):", len(encrypted_blob))

    # 2. Protect printed key backup with GF(2^6) check letters
    seg_a, seg_b = encode_key_backup(master_key)
    print("Backup segment A:", seg_a)
    print("Backup segment B:", seg_b)

    # 3. Introduce a single-letter typo in segment A
    wrong_char = ALPHABET[(ALPHABET.index(seg_a[5]) + 7) % 64]
    typo_seg_a = seg_a[:5] + wrong_char + seg_a[6:]
    assert not verify_check(typo_seg_a)

    # 4. Auto-correct typo and decrypt original file bytes
    restored_key = recover_key_backup([typo_seg_a, seg_b])
    assert restored_key == "".join(master_key.split())

    decrypted_bytes = decrypt(encrypted_blob, key=restored_key, as_str=False)
    assert decrypted_bytes == binary_file
    assert sinha_hash(decrypted_bytes) == original_digest
    print("Typo repaired, file decrypted, and digest verified:", original_digest[:20] + "...")


if __name__ == "__main__":
    main()

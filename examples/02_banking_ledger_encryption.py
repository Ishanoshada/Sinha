"""Example 02: Encrypted Banking Ledger & Audit Trail using SinhaCipher and MAC.

Demonstrates:
- Encrypting customer account & wire transfer records with SinhaCipher (Key mode)
- Hash-chaining ledger entries with sinha_hash() and fingerprint()
- Authenticating each ledger block with sinha_mac() and verifying in constant time
- Detecting tampered ciphertext or altered transaction amounts
"""

import json

from sinha import (
    ALPHABET,
    SinhaCipher,
    fingerprint,
    generate_key,
    mac_verify,
    sinha_hash,
    sinha_mac,
)


class BankingVault:
    """Append-only encrypted banking ledger with hash-chain and MAC integrity."""

    def __init__(self):
        self.vault_key = generate_key()
        self.audit_mac_key = generate_key()
        self.cipher = SinhaCipher(key=self.vault_key)
        self.entries = []
        self.prev_hash = sinha_hash("GENESIS-LEDGER-BLOCK")

    def record_transfer(self, tx_id, from_acct, to_acct, amount_lkr, note=""):
        record = {
            "tx_id": tx_id,
            "from": from_acct,
            "to": to_acct,
            "amount_lkr": amount_lkr,
            "note": note,
        }
        ciphertext = self.cipher.encrypt(json.dumps(record, ensure_ascii=False))
        chain_input = f"{self.prev_hash}|{tx_id}|{ciphertext}"
        entry_hash = sinha_hash(chain_input)
        entry_mac = sinha_mac(self.audit_mac_key, entry_hash)
        entry = {
            "tx_id": tx_id,
            "ciphertext": ciphertext,
            "prev_hash": self.prev_hash,
            "entry_hash": entry_hash,
            "fingerprint": fingerprint(entry_hash),
            "mac": entry_mac,
        }
        self.entries.append(entry)
        self.prev_hash = entry_hash
        return entry

    def read_and_verify_ledger(self):
        expected_prev = sinha_hash("GENESIS-LEDGER-BLOCK")
        decrypted_records = []
        for entry in self.entries:
            assert entry["prev_hash"] == expected_prev, "Broken hash chain!"
            recomputed = sinha_hash(
                f"{entry['prev_hash']}|{entry['tx_id']}|{entry['ciphertext']}"
            )
            assert recomputed == entry["entry_hash"], "Entry hash mismatch!"
            assert mac_verify(self.audit_mac_key, entry["entry_hash"], entry["mac"]), "MAC mismatch!"
            plaintext = self.cipher.decrypt(entry["ciphertext"])
            decrypted_records.append(json.loads(plaintext))
            expected_prev = entry["entry_hash"]
        return decrypted_records


def main():
    vault = BankingVault()
    e1 = vault.record_transfer("TX-1001", "ACC-001", "ACC-042", 25000.50, "Supplier payment")
    e2 = vault.record_transfer("TX-1002", "ACC-042", "ACC-099", 1200.00, "සේවා ගාස්තුව")
    print("TX-1001 fingerprint:", e1["fingerprint"])
    print("TX-1002 fingerprint:", e2["fingerprint"])

    verified = vault.read_and_verify_ledger()
    assert len(verified) == 2
    assert verified[1]["note"] == "සේවා ගාස්තුව"
    print("Verified ledger records:", verified)

    # Simulate tampering with ciphertext
    bad_ct = e1["ciphertext"][:-1] + ALPHABET[(ALPHABET.index(e1["ciphertext"][-1]) + 1) % 64]
    try:
        vault.cipher.decrypt(bad_ct)
    except ValueError as err:
        print("Tampered banking ciphertext rejected:", err)


if __name__ == "__main__":
    main()

# Sinha Examples

Seven runnable example scripts demonstrating real-world usage of the `sinha` Python package (`01` to `05`) and the **Sinha Web REST API** at [https://sinha.ishanoshada.com/](https://sinha.ishanoshada.com/) (`06` and `07`).

## Local Package Examples (Zero External Dependencies)

| Script | Topic | Primitives Used |
| :--- | :--- | :--- |
| `01_login_auth_system.py` | User registration, password strength floor, salted login verification, MAC session tokens | `estimate_entropy`, `crack_time`, `derive_key`, `sinha_mac`, `mac_verify` |
| `02_banking_ledger_encryption.py` | Encrypted banking transaction vault with hash-chained blocks & tamper rejection | `SinhaCipher`, `sinha_hash`, `fingerprint`, `sinha_mac`, `mac_verify` |
| `03_secure_file_vault_and_recovery.py` | Binary file encryption + `GF(2^6)` single-symbol typo recovery for printed key backups | `encrypt`, `decrypt`, `sinha_hash`, `with_check`, `verify_check`, `correct_check` |
| `04_webhook_and_document_search.py` | Replay-safe webhook signing + consistent shard bucketing & Sinhala substring search | `sinha_mac`, `mac_verify`, `SinhaRoll` (`hash`, `bucket`, `find_all`) |
| `05_sealed_secrets_and_kdf_calibration.py` | Key vs Password vs Dual encryption modes, `WeakPasswordError`, `xof` subkeys & `calibrate` | `encrypt`, `decrypt`, `WeakPasswordError`, `generate_passphrase`, `xof`, `calibrate` |

Run any local example:

```shell
python examples/01_login_auth_system.py
python examples/02_banking_ledger_encryption.py
python examples/03_secure_file_vault_and_recovery.py
python examples/04_webhook_and_document_search.py
python examples/05_sealed_secrets_and_kdf_calibration.py
```

## REST API Examples (`https://sinha.ishanoshada.com/`)

Requires `requests` (`pip install requests`). Both scripts fetch a session cookie + `X-CSRF-Token` from `GET /api/csrf-token` before issuing `POST` requests.

| Script | Topic | Endpoints Covered |
| :--- | :--- | :--- |
| `06_api_all_endpoints_demo.py` | Complete API walkthrough calling every endpoint | All 27 endpoints (`/health`, `/api/info`, `/api/docs`, `/api/csrf-token`, `/api/keygen`, `/api/passphrase`, `/api/password/*`, `/api/encrypt*`, `/api/decrypt*`, `/api/hash*`, `/api/fingerprint`, `/api/mac*`, `/api/roll/*`, `/api/check/*`, `/api/kdf/derive`, `/api/xof`) |
| `07_api_banking_login_workflow.py` | End-to-end remote auth, encrypted wire transfer, and encrypted statement file workflow | `/api/csrf-token`, `/api/passphrase`, `/api/password/check`, `/api/kdf/derive`, `/api/keygen`, `/api/mac*`, `/api/encrypt*`, `/api/decrypt*`, `/api/hash*` |

Run against the live API (`https://sinha.ishanoshada.com/`) or override `SINHA_API_BASE` for a local Flask instance:

```shell
python examples/06_api_all_endpoints_demo.py
python examples/07_api_banking_login_workflow.py

# Or against a local Flask server:
SINHA_API_BASE=http://127.0.0.1:5000 python examples/06_api_all_endpoints_demo.py
```

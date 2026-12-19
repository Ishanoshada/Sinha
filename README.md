# sinha

**Sinha (`v1.2.0`)** is a zero-dependency, Python standard-library-only cryptographic and encoding toolkit built around a custom **512-bit wide-trail SPN (`SinhaPerm`)** and **sponge XOF**, encoding keys, ciphertexts, hashes, and MAC tags into a **64-letter Sinhala alphabet**.

### Highlights

- **Authenticated Encryption (`SinhaCipher`, `encrypt`, `decrypt`):** Duplex sponge AEAD with a 128-bit authentication tag, Padme length bucketing, and support for **Key**, **Password** (memory-hard `ROMix` KDF, 64 MiB default), and **Dual (Password + Key)** modes.
- **Public-Key Crypto (`generate_keypair`, `encrypt_pk`, `decrypt_pk`, `sign`, `verify`):** RSA-OAEP hybrid encryption and RSA-PSS signatures built on top of the Sinha sponge (`xof()` doubles as hash and MGF on domains 11–15), with Sinhala-letter key text, checksums, and `scrypt`-sealed private keys by default.
- **Hashing & Authentication (`SinhaHash`, `sinha_hash`, `sinha_mac`, `mac_verify`):** NFC-normalized 258-bit streaming sponge hash, 132-bit keyed MAC with constant-time verification, and 48-bit human-comparable fingerprints.
- **Fast Search & Typo Recovery (`SinhaRoll`, `with_check`, `correct_check`):** Non-cryptographic 61-bit universal polynomial rolling hash (`SinhaRoll`) and $\text{GF}(2^6)$ single-symbol error-correcting / double-error-detecting check codes (`SinhaCheck`).
- **Sinhala-JWT (`sinha.jwt`):** signed (MAC), encrypted (AEAD) and nested JSON Web Tokens with key rotation, revocation and refresh-token reuse detection.
- **Full CLI & Zero External Dependencies:** Pure Python (`>= 3.9`) with an integrated `sinha` / `python -m sinha` command-line interface.

## Install

```shell
pip install sinha
```

Or clone from GitHub and install in editable mode:

```shell
git clone https://github.com/ishanoshada/Sinha.git
cd Sinha
pip install -e .
```

Run the built-in smoke check:

```shell
sinha smoke
# or without console scripts:
python -m sinha smoke
```

## CLI Commands

Installing the package exposes the `sinha` command (also runnable via `python -m sinha`):

```shell
# Keys & passphrases
sinha keygen
sinha passphrase --bits 128

# Encrypt & decrypt (key, password, dual, or file mode)
sinha encrypt "ආයුබෝවන්, Hello!" -k "<44-letter-key>"
sinha decrypt "<ciphertext>" -k "<44-letter-key>"
sinha encrypt -f secret.bin -k "<44-letter-key>" -o secret.enc
sinha decrypt -f secret.enc -k "<44-letter-key>" --bytes -o secret.bin
sinha encrypt "secret" -p "<passphrase>" --logn 8 --unsafe-low-cost
sinha decrypt "<ciphertext>" -p "<passphrase>" --logn 8 --unsafe-low-cost

# Hash, fingerprint & MAC verification
sinha hash "ශ්‍රී ලංකා" --group 8
sinha hash README.md
sinha hash-file README.md
sinha hash-verify "<hash>" README.md
sinha fingerprint "ishan"
sinha mac "secret-key" "hello world"
sinha mac-verify "secret-key" "<mac-tag>" "hello world"

# Rolling hash & GF(2^6) check codes
sinha roll --seed demo hash "abc"
sinha roll --seed demo bucket "key-1" --buckets 1024
sinha roll --seed demo find "ශ්‍රී ලංකාව ශ්‍රී ලංකා" "ශ්‍රී ලංකා"
sinha check encode "කඛගඝඞඅආ"
sinha check verify "<encoded>"
sinha check correct "<typo>"

# Password strength & KDF utilities
sinha password check "MySecret123!"
sinha kdf calibrate --seconds 2.0
sinha kdf derive "password" "salt" --logn 10 --passes 1

# RSA public-key crypto
sinha rsa keygen  --pub-out alice.pub --priv-out alice.key -p "<passphrase>"
sinha rsa fingerprint --pub alice.pub
sinha rsa encrypt --pub alice.pub "ආයුබෝවන්" > msg.txt
sinha rsa decrypt --priv alice.key -p "<passphrase>" -f msg.txt
sinha rsa sign    --priv alice.key -p "<passphrase>" "pay 100 LKR" > sig.txt
sinha rsa verify  --pub alice.pub --sig sig.txt "pay 100 LKR"    # exit 0 or 1
```

> **Private-key sealing:** `rsa keygen -p …` seals the key with **`hashlib.scrypt`** (128 MiB, N=2¹⁷, r=8; OWASP-recommended) by default, which takes ~0.4 s instead of minutes. Use `--kdf sinha` for the pure-Python `ROMix` KDF (much slower; requires `--logn`/`--unsafe-low-cost` on every open). Tune with `--scrypt-logn` (15–22).

## Architecture & Algorithms

<!--
![Sinha Architecture and Algorithms](docs/sinha-architecture.svg)
-->
For full mathematical derivations, finite-field polynomials, round formulas, sponge domains, Padme bucketing, and wire layouts, see [docs/MATH_AND_FORMULAS.md](docs/MATH_AND_FORMULAS.md) (English) and [docs/MATH_AND_FORMULAS_SI.md](docs/MATH_AND_FORMULAS_SI.md) (සිංහල).

---

## Encrypt & Decrypt

All encryption functions authenticate ciphertext with a 128-bit AEAD tag, apply Padme length bucketing, and encode output as Sinhala-alphabet letter groups.

### 1. Key Mode (`SinhaCipher` and functional API)

```python
from sinha import SinhaCipher, decrypt, encrypt, generate_key

key = generate_key()  # 256-bit key encoded as 44 Sinhala letters
print("Key       :", key)

# Object-oriented facade
cipher = SinhaCipher(key=key)
token = cipher.encrypt("ආයුබෝවන්, Hello!")
print("Encrypted :", token[:40] + "...")
print("Decrypted :", cipher.decrypt(token))

# Function API (strings and raw bytes)
raw_token = encrypt(b"\x00\x01binary payload", key=key)
raw_out = decrypt(raw_token, key=key, as_str=False)
print("Bytes out :", raw_out)
```

### 2. Password Mode (Memory-hard KDF)

Password mode uses the ROMix KDF (`MIN_LOGN = 20`, 64 MiB default) and rejects weak passwords (`< 64` estimated bits) with `WeakPasswordError`.

```python
from sinha import WeakPasswordError, decrypt, encrypt, generate_passphrase

# Weak passwords are rejected by default
try:
    encrypt("secret", password="password123")
except WeakPasswordError as err:
    print("Rejected  :", err)

# Generate a strong pronounceable passphrase (~128 bits)
passphrase = generate_passphrase(128)
print("Passphrase:", passphrase)

# Production default uses logn=20 (64 MiB); unsafe_low_cost=True is for fast tests ONLY
token = encrypt("secret message", password=passphrase, logn=8, unsafe_low_cost=True)
print("Encrypted :", token[:40] + "...")
print("Decrypted :", decrypt(token, password=passphrase, logn=8, unsafe_low_cost=True))
```

> Use `calibrate(seconds=2.0)` to select `(logn, passes)` parameters suited to your machine. Never use `unsafe_low_cost=True` to protect real data.

### 3. Dual Mode (Password + Key) & Tamper Rejection

```python
from sinha import ALPHABET, SinhaCipher, generate_key, generate_passphrase

key = generate_key()
passphrase = generate_passphrase(128)

dual = SinhaCipher(password=passphrase, key=key, logn=8, unsafe_low_cost=True)
token = dual.encrypt("dual-protected data")
print("Decrypted :", dual.decrypt(token))

# Any modification or wrong credential raises ValueError
tampered = token[:-1] + ALPHABET[(ALPHABET.index(token[-1]) + 1) % 64]
try:
    dual.decrypt(tampered)
except ValueError as err:
    print("Tamper detected:", err)
```

### 4. RSA Public-Key Mode

A hybrid construction: a random **256-bit session key** is wrapped with **RSA-OAEP**, and the message itself is encrypted with the Sinha duplex AEAD. Signatures use **RSA-PSS**. Both OAEP and PSS use `xof()` as the hash and mask function on new domains 11–15. Raw "textbook RSA" is not exposed.

```python
from sinha import (
    generate_keypair, export_public, export_private,
    import_public, import_private,
    encrypt_pk, decrypt_pk, sign, verify,
    key_fingerprint, generate_passphrase,
)

# Generate a 2048-bit key pair (~1 s)
public, private = generate_keypair(2048)

# Export as Sinhala letters (public key + checksum; private key optionally sealed)
pub_text  = export_public(public)
priv_text = export_private(private, password=generate_passphrase(128))

# Fingerprint for out-of-band trust
print("Fingerprint:", key_fingerprint(public))

# Hybrid encrypt / decrypt
token = encrypt_pk("ආයුබෝවන්", public)
print("Decrypted :", decrypt_pk(token, private))

# Sign / verify (RSA-PSS)
sig = sign("pay 100 LKR", private)
print("Valid     :", verify("pay 100 LKR", sig, public))
print("Forged    :", verify("pay 900 LKR", sig, public))

# Round-trip a key text through import
same = import_public(pub_text)
print("Same key  :", key_fingerprint(same) == key_fingerprint(public))
```

**Key-file password KDF:**

- **Default:** `hashlib.scrypt` (C, 128 MiB, N=2¹⁷). About **0.4 s** per open on a typical laptop.
- **Pure-Sinha option:** `--kdf sinha` (pure-Python `ROMix`; ~1–2 min per open at `logn=20`, so use it only if you specifically want the all-Sinha path).
- **Detection on load:** auto-detected from the key file header, so no flag is needed to *open* a key. But to *re-open* a Sinha-KDF key you must pass the same `--logn` / `--unsafe-low-cost` you used to create it.
- **Safety floor:** moduli below **1024 bits** are rejected even with `unsafe_small=True`. Damaged headers fail fast with `ValueError` (no slow guessing).
- **Failure oracle:** every decrypt failure raises the same `SinhaRSAError`, and a bad RSA unwrap follows the same path as a bad AEAD tag.

---

## Sinhala-JWT

`sinha.jwt` is a zero-dependency JSON Web Token implementation signed with the Sinha **MAC** and encrypted with the Sinha **AEAD** (signed `SJWT`, encrypted `SJWE`, or nested). Tokens are Sinhala letters by default, or ASCII (`encoding="b64"`) for HTTP headers/cookies. Full guide: [docs/JWT.md](docs/JWT.md).

```python
from sinha.jwt import SinhaKey, SinhaJWT, encode, decode, KeyRing

key = SinhaKey.generate()
token = encode({"role": "admin"}, key, subject="user-42", expires_in="15m")   # signed
print(decode(token, key))

secret = encode({"ssn": "..."}, key, mode="encrypt")        # opaque payload
nested = encode({"x": 1}, key, mode="nested", encoding="b64")

jwt = SinhaJWT(key, issuer="api", audience="web")           # access/refresh, rotation,
pair = jwt.issue_pair("user-42"); pair2 = jwt.refresh(pair.refresh)  # reuse detection
```

Highlights: key separation (MAC/AEAD sub-keys), strict canonical decoding, algorithm allow-lists, `exp` required by default, `kid` key rotation (`KeyRing`), revocation + one-time tokens, `recode` (Sinhala ↔ ASCII, no key), 3–8× faster encode/decode, and a full `sinha jwt` CLI (keygen, sign, verify, encrypt, decrypt, inspect, recode, rekey, pair).

## Hash & Hash Check

### 1. Sponge Hash, Streaming (`SinhaHash`), and Fingerprint

```python
from sinha import SinhaHash, fingerprint, sinha_hash

# One-shot hash (43 Sinhala letters = 258 bits, NFC-normalized for strings)
digest_letters = sinha_hash("ශ්‍රී ලංකා", group=8)
print("Hash      :", digest_letters)

# Streaming hash & copy
h = SinhaHash(b"hello ")
h_copy = h.copy()
h.update(b"world")
h_copy.update(b"world")
print("Streaming :", h.letters())
print("Matches   :", h.digest() == h_copy.digest(), h.letters() == sinha_hash("hello world"))

# Short 8-letter human-comparable fingerprint (48-bit, not collision-resistant)
print("Fingerpr. :", fingerprint("ishan"))
```

### 2. Hash Check / MAC Verification (`sinha_mac` & `mac_verify`)

Use `sinha_mac` and `mac_verify` for keyed integrity checks (e.g., verifying stored hashes or message authenticity in constant time):

```python
from sinha import mac_verify, sinha_hash, sinha_mac

# Plain hash check
stored_hash = sinha_hash("my-message")
print("Hash match:", sinha_hash("my-message") == stored_hash)
print("Tampered  :", sinha_hash("tampered") == stored_hash)

# Keyed MAC check (constant-time)
mac_tag = sinha_mac("secret-key", "hello world")
print("MAC tag   :", mac_tag)
print("Valid key :", mac_verify("secret-key", "hello world", mac_tag))
print("Wrong key :", mac_verify("wrong-key", "hello world", mac_tag))
print("Wrong msg :", mac_verify("secret-key", "altered", mac_tag))
```

### 3. Rolling Hash (`SinhaRoll`, non-cryptographic)

```python
from sinha import SinhaRoll

roll = SinhaRoll(seed="demo")
print("Roll hash :", roll.hash("abc"))
print("Bucket    :", roll.bucket("key-1", 1024))
print("Find all  :", roll.find_all("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා"))
```

### 4. Sinhala-Letter Error Check & Correction (`GF(2^6)`)

Detects double-symbol errors and corrects any single-symbol typo for strings made exclusively of characters from `sinha.ALPHABET`:

```python
from sinha import correct_check, verify_check, with_check

coded = with_check("කඛගඝඞඅආ")
print("With check:", coded, "| valid:", verify_check(coded))

# Introduce a single-letter typo
typo = coded[:3] + ("අ" if coded[3] != "අ" else "ආ") + coded[4:]
print("With typo :", typo, "| valid:", verify_check(typo))

fixed, status = correct_check(typo)
print("Corrected :", fixed, f"[{status}]", "| restored:", fixed == coded)
```

---

## Structural Metrics Summary

Measured by the structural analysis suite (note: these are internal design/metric checks, not independent third-party cryptanalysis):

| Component | Key Verified Metrics |
| :--- | :--- |
| **S-box** (`S(x) = A·x⁻¹ ⊕ c`) | Bijective, `0` fixed & complement-fixed points, DU = `4`, NL = `112`, algebraic degree = `7` |
| **Cauchy MDS (8×8)** | Rank = `8`, `0/8820` singular submatrices (`k ≤ 4`), exhaustive weight-1 branch number = `9` |
| **SinhaPerm (512-bit SPN)** | `500/500` distinct bijection smoke, avalanche `255.6/512`, 12-round diffusion `63.8/64` bytes, `12` distinct RC byte₀ |
| **Sponge XOF (r=128, c=384)** | Deterministic, `118/256` 1-byte flip avalanche, distinct domain/NUL/padding outputs |
| **AEAD Duplex Wrap** | `16`-byte (`128`-bit) tag, key/nonce/AD/ciphertext sensitivity, empty-AD roundtrip |
| **sinha_hash / MAC** | `43`-letter output, NFC-idempotent, streaming == one-shot, `0` fingerprint dups (`n=200`), constant-time `mac_verify` |
| **ROMix KDF & Entropy** | `MIN_LOGN = 20` (`64 MiB` floor), deterministic/salt/pass separation, heuristic entropy scoring |
| **Encrypt / Decrypt** | Key/password/dual modes, tamper & wrong-password `ValueError`, Padme bucketing (`0/10/50B → 114B`, `100B > 50B`, `500B > 100B`) |
| **SinhaRoll & SinhaCheck** | `0` collisions (`n=5000`, mod `2⁶¹−1`), `21` bucket spread (`<300`), `441/441` single-error corrections over `GF(2⁶)` |
| **RSA** | 2048-bit hybrid (OAEP + Sinha AEAD) + PSS round-trip; wrong-key / tampered-ciphertext / forged-message / corrupted-key all rejected; key text length + checksum enforced; `scrypt`-sealed private keys auto-detected on load |

---

## Modules

- `sinha.core`: constants (`ROUNDS`, `RATE`, `TAG_LEN`, `M64`), `GF(2^8)` arithmetic (`gf.py`), `SinhaPerm` SPN (`permutation.py`), and sponge XOF (`sponge.py`)
- `sinha.encoding`: Sinhala 6-bit alphabet encoding and key helpers (`codec.py`), and `GF(2^6)` single-symbol error detection/correction (`checks.py`)
- `sinha.kdf`: memory-hard ROMix derivation (`romix.py`) and password strength/passphrase helpers (`passwords.py`)
- `sinha.cipher`: duplex AEAD wrap and Padme padding (`aead.py`), plus `encrypt`, `decrypt`, and `SinhaCipher` (`api.py`)
- `sinha.hashing`: streaming sponge hash, MAC, and fingerprint (`sponge_hash.py`), plus `SinhaRoll` rolling hash (`rolling.py`)
- `sinha.rsa`: `primes.py` (Miller–Rabin, prime generation), `keys.py` (key objects, keygen, Sinhala-letter import/export, `scrypt`/Sinha password sealing), `oaep.py` / `hybrid.py` / `pss.py` (encryption and signatures), and `constants.py`
- `sinha.jwt`: Sinhala-JWT - `tokens.py` (sign/encrypt/nested), `keys.py` (`SinhaKey`, `KeyRing`), `claims.py`, `codec.py`, `revocation.py`, `issuer.py` (`SinhaJWT`), `cli.py`
- `sinha.cli`: command-line interface entrypoint for `sinha` and `python -m sinha`

Import supported public APIs from `sinha` (or from the corresponding subpackages).

## Examples

Runnable sample applications and REST API demos are in [`examples/`](examples/README.md):

- [`01_login_auth_system.py`](examples/01_login_auth_system.py): Salted ROMix password auth, strength checks, and MAC session tokens
- [`02_banking_ledger_encryption.py`](examples/02_banking_ledger_encryption.py): Encrypted banking transaction vault with hash-chained blocks and MAC integrity
- [`03_secure_file_vault_and_recovery.py`](examples/03_secure_file_vault_and_recovery.py): Binary file encryption and `GF(2^6)` single-letter typo recovery on key backups
- [`04_webhook_and_document_search.py`](examples/04_webhook_and_document_search.py): Replay-safe webhook signing and `SinhaRoll` sharding / Sinhala text search
- [`05_sealed_secrets_and_kdf_calibration.py`](examples/05_sealed_secrets_and_kdf_calibration.py): Key, Password, and Dual modes, `xof` subkeys, and `calibrate()`
- [`06_api_all_endpoints_demo.py`](examples/06_api_all_endpoints_demo.py): Full REST API client calling all 27 endpoints on [sinha.ishanoshada.com](https://sinha.ishanoshada.com/)
- [`07_api_banking_login_workflow.py`](examples/07_api_banking_login_workflow.py): End-to-end remote auth, encrypted transfer, and statement file workflow via the API
- [`08_rsa_public_key_and_signatures.py`](examples/08_rsa_public_key_and_signatures.py): 2048-bit RSA-OAEP hybrid encryption, RSA-PSS signatures, and `scrypt`/`sinha` private-key sealing
- [`09_api_rsa_endpoints_demo.py`](examples/09_api_rsa_endpoints_demo.py): Full `sinha.rsa` REST API demo against [sinha.ishanoshada.com](https://sinha.ishanoshada.com/)
- [`10_jwt_authentication_workflow.py`](examples/10_jwt_authentication_workflow.py): Local Sinhala-JWT issuance, Role-Based Access Control (RBAC), and replay-attack detection
- [`11_api_jwt_endpoints_demo.py`](examples/11_api_jwt_endpoints_demo.py): Stateless `sinha.jwt` REST API demo (keygen, encode, decode, inspect) against [sinha.ishanoshada.com](https://sinha.ishanoshada.com/)


## Tests

```shell
python -m pytest tests/ -v      # or: python -m unittest discover tests
```
## Companion projects

`sinha` ships in multiple languages against the same wire format. Pick whichever
fits your stack; they interoperate.

| Project | CLI install | Library install | Source |
|---|---|---|---|
| **Website** | - | - | <https://sinha.ishanoshada.com> |
| **Web app** | - | - | <https://github.com/Ishanoshada/Sinha-Web> |
| **Python** (this package) | `pip install Sinha` | `pip install Sinha` | <https://github.com/Ishanoshada/Sinha> |
| **Node.js** | `npm install -g @ishanoshada/sinha` | `npm install @ishanoshada/sinha` | <https://github.com/Ishanoshada/Sinha-Node> |
| **Go** | `go install github.com/Ishanoshada/Sinha-GoLang/cmd/sinha@latest` | `go get github.com/Ishanoshada/Sinha-GoLang` | <https://github.com/Ishanoshada/Sinha-GoLang> |
| **Rust** | `cargo install sinha` | `cargo add sinha` | <https://github.com/Ishanoshada/Sinha-Rust> |
| **C++** | Release ZIPs (`sinha.exe` / `sinha`) | Release ZIPs (`sinha.dll` / `libsinha.so` / `libsinha.a`) | <https://github.com/Ishanoshada/Sinha-C-plus-plus> |

- **Python on PyPI:** <https://pypi.org/project/Sinha/>
- **Node.js on npm:** <https://www.npmjs.com/package/@ishanoshada/sinha>
- **Go package docs:** <https://pkg.go.dev/github.com/Ishanoshada/Sinha-GoLang>
- **Rust on crates.io:** <https://crates.io/crates/sinha>
- **C++ releases:** <https://github.com/Ishanoshada/Sinha-C-plus-plus/releases/latest>

Interop is the whole point of the KATs: a token or ciphertext produced by the
Python package verifies with the Rust, Node.js, Go, and C++ implementations, and
vice versa (modulo the documented [known
differences](https://github.com/Ishanoshada/Sinha-Rust#known-differences-from-the-python-package)).
The web build targets the same wire format via WebAssembly, so it consumes and
produces identical tokens in the browser.

## Open Cryptanalysis Challenge

Think you can crack `SinhaPerm`, recover a key, forge a 128-bit AEAD / MAC / RSA-PSS tag, or collide `sinha_hash` faster than brute force? Please try — `Sinha` loves bold challengers until the math proves otherwise.

Start with the built-in attack walkthrough in [`crack-try/crack_attempt_demo.py`](crack-try/crack_attempt_demo.py):

```shell
python crack-try/crack_attempt_demo.py
```

If you manage to break any part of the algorithm or spot a cryptanalytic flaw, send a short PoC or write-up to **[ishan.kodithuwakku.official@gmail.com](mailto:ishan.kodithuwakku.official@gmail.com)**.


## Credits

- **Author:** Ishan Oshada — [ishanoshada.com](https://ishanoshada.com)
- **Repository:** [github.com/ishanoshada/Sinha](https://github.com/ishanoshada/Sinha)

![Views](https://dynamic-repo-badges.vercel.app/svg/count/7/Repository%20Views/sinha)

# Security Policy

## Supported Versions

Sinha is an experimental cryptographic toolkit. Security updates are applied to the latest released version only.

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

If you believe you have found a security flaw in Sinha — including but not limited to:

- Weaknesses in `SinhaPerm`, the sponge XOF, AEAD wrap, or tag verification
- Key recovery, forgery, or collision attacks on `sinha_hash` / `sinha_mac`
- KDF (ROMix) weaknesses or parameter bypasses
- Encoding, padding, or Padme bucketing flaws
- CLI, file-handling, or web API security issues

please report it privately.

### How to Report

Send a short write-up or proof-of-concept to:

**ishan.kodithuwakku.official@gmail.com**

Include, where possible:

- Affected component and version
- Description of the issue and its impact
- Steps to reproduce or a minimal PoC
- Any suggested fix or mitigation

You may also use GitHub's **private vulnerability reporting** feature on the repository if enabled.

### What to Expect

- **Acknowledgement** within 72 hours of your report
- **Initial assessment** (accepted / needs more info / declined) within 7 days
- **Status updates** as the issue is investigated and fixed
- **Credit** in the release notes for accepted reports, unless you prefer to remain anonymous

### Scope

In scope:

- The `sinha` Python package and CLI (`v1.0.x`)
- The Sinha-Web Flask application and REST API
- Cryptographic and encoding logic in `sinha.core`, `sinha.cipher`, `sinha.hashing`, `sinha.kdf`, and `sinha.encoding`

Out of scope:

- Issues requiring physical access to a victim's device
- Social engineering
- Denial-of-service via resource exhaustion on public endpoints beyond documented rate limits
- Reports that only state "custom crypto is bad" without a concrete attack or PoC
- Vulnerabilities in third-party dependencies (report those upstream)

### Research Notice

Sinha has **not** received independent third-party cryptanalysis. Structural metrics published in the README are internal design checks, not a security proof. An open cryptanalysis challenge is maintained in `crack-try/`; successful breaks with a PoC are welcome and will be credited.

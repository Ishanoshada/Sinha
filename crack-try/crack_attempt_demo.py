"""Open Cryptanalysis Lab: Full Cracking & Attack-Attempt Walkthrough for Sinha v1.0.0.

This single-file script walks through how a challenger probes and attempts to
break Sinha across five attack surfaces:
  1. Algebraic & S-box structural analysis (fixed points, DU, MDS branch number)
  2. AEAD ciphertext forgery & bit-flip tampering attempts
  3. Sponge MAC length-extension & hash collision search benchmark
  4. Dictionary cracking on weak passwords vs memory-hard ROMix passphrases
  5. 256-bit key brute-force rate measurement & time extrapolation

Run:
    python crack-try/crack_attempt_demo.py

If you find an actual break faster than brute force, send your PoC to:
    ishan.kodithuwakku.official@gmail.com
"""

import time

from sinha import (
    ALPHABET,
    MDS,
    MIN_LOGN,
    RATE,
    ROUNDS,
    SBOX,
    TAG_LEN,
    WeakPasswordError,
    crack_time,
    decrypt,
    encrypt,
    generate_key,
    generate_passphrase,
    gmul,
    mac_verify,
    sinha_hash,
    sinha_mac,
)


def stage_1_algebraic_probe():
    print("\n[1] Algebraic Probe: S-box DDT & Cauchy MDS Branch Number")
    fixed_pts = sum(1 for x in range(256) if SBOX[x] == x)
    comp_fixed = sum(1 for x in range(256) if SBOX[x] == (x ^ 0xFF))

    # Compute max Differential Uniformity (DU) across all non-zero input diffs
    max_du = 0
    for dx in range(1, 256):
        counts = {}
        for x in range(256):
            dy = SBOX[x] ^ SBOX[x ^ dx]
            counts[dy] = counts.get(dy, 0) + 1
        max_du = max(max_du, max(counts.values()))

    # Verify weight-1 MDS diffusion (branch number for single-byte input difference)
    min_branch = 99
    for col in range(8):
        for val in (1, 2, 0x57, 0xFF):
            out = [gmul(MDS[row][col], val) for row in range(8)]
            wt_out = sum(1 for b in out if b != 0)
            min_branch = min(min_branch, 1 + wt_out)

    print(f"    S-box fixed points={fixed_pts}, comp-fixed={comp_fixed}, max DU={max_du}")
    print(f"    MDS weight-1 branch={min_branch}, SPN rounds={ROUNDS}, rate={RATE}B, tag={TAG_LEN}B")
    assert fixed_pts == 0 and comp_fixed == 0 and max_du == 4 and min_branch == 9


def stage_2_aead_forgery_attempts(target_ct, real_key):
    print("\n[2] AEAD Forgery Attempt: Symbol Flip, Truncation & Random Tag Trials")
    forged = 0
    attempts = 0

    # A. Flip every position in a sample slice of the ciphertext
    for pos in range(min(40, len(target_ct))):
        ch = target_ct[pos]
        if ch.isspace():
            continue
        alt = ALPHABET[(ALPHABET.index(ch) + 1) % 64]
        candidate = target_ct[:pos] + alt + target_ct[pos + 1:]
        attempts += 1
        try:
            decrypt(candidate, key=real_key)
            forged += 1
        except ValueError:
            pass

    # B. Truncation / extension attempts
    for candidate in (target_ct[:-4], target_ct + ALPHABET[0] * 4):
        attempts += 1
        try:
            decrypt(candidate, key=real_key)
            forged += 1
        except ValueError:
            pass

    print(f"    Forgery attempts: {attempts} | Accepted forgeries: {forged}")
    assert forged == 0


def stage_3_mac_and_hash_attack_attempts():
    print("\n[3] Hash Collision & MAC Length-Extension Attempt")
    secret = "super-secret-mac-key"
    msg = "transfer=100"
    tag = sinha_mac(secret, msg)

    # Attempt 1: Append extra data without knowing secret (length extension / boundary shift)
    ext_attempts = [
        ("transfer=100&admin=1", tag),
        ("transfer=100\x00\x80&admin=1", tag),
    ]
    forged_mac = sum(1 for m, t in ext_attempts if mac_verify(secret, m, t))
    print(f"    MAC forgery/extension hits: {forged_mac}/{len(ext_attempts)}")
    assert forged_mac == 0

    # Attempt 2: Birthday / partial prefix collision search on 3-letter prefix (18 bits)
    seen = {}
    t0 = time.perf_counter()
    collision = None
    for i in range(4000):
        candidate = f"probe-{i}"
        digest = sinha_hash(candidate)
        prefix = digest[:3]
        if prefix in seen and seen[prefix] != candidate:
            collision = (seen[prefix], candidate, prefix)
            break
        seen[prefix] = candidate
    elapsed = time.perf_counter() - t0
    rate = 4000 / max(elapsed, 1e-6)
    print(f"    3-letter (18-bit) demo prefix hit: {collision}")
    print(f"    Hash throughput ~ {rate:,.0f} H/s (full 258-bit preimage ~ 2^256 work)")


def stage_4_dictionary_crack_demo():
    print("\n[4] Password Cracking Demo: Misconfigured Weak Password vs Strong Passphrase")
    wordlist = [
        "123456", "admin", "letmein", "qwerty", "welcome",
        "password123", "srilanka", "football", "dragon",
    ]

    # Case A: Attacker cracks a target where user bypassed WeakPasswordError + used low KDF cost
    weak_target = encrypt(
        "weak-vault-secret",
        password="password123",
        logn=8,
        passes=1,
        allow_weak=True,
        unsafe_low_cost=True,
    )
    cracked_pw = None
    t0 = time.perf_counter()
    for guess in wordlist:
        try:
            pt = decrypt(weak_target, password=guess, logn=8, passes=1, unsafe_low_cost=True)
            cracked_pw = (guess, pt)
            break
        except ValueError:
            continue
    dt = time.perf_counter() - t0
    print(f"    [Weak + low-cost] Cracked with dictionary in {dt:.3f}s -> {cracked_pw}")
    assert cracked_pw == ("password123", "weak-vault-secret")

    # Case B: Default policy blocks weak passwords before encryption even happens
    try:
        encrypt("protected-secret", password="password123", logn=8, unsafe_low_cost=True)
        raise AssertionError("Expected WeakPasswordError")
    except WeakPasswordError as err:
        print(f"    [Default policy] Blocked weak password upfront: {err}")

    # Case C: Strong generated passphrase + standard MIN_LOGN=20 cost
    strong_phrase = generate_passphrase(128)
    print(f"    [Strong passphrase] Example 128-bit phrase: {strong_phrase!r} (MIN_LOGN={MIN_LOGN})")


def stage_5_key_bruteforce_benchmark(target_ct):
    print("\n[5] 256-Bit Key Brute-Force Benchmark")
    trials = 200
    t0 = time.perf_counter()
    for _ in range(trials):
        guess_key = generate_key()
        try:
            decrypt(target_ct, key=guess_key)
            raise AssertionError("Unexpected key collision!")
        except ValueError:
            pass
    elapsed = time.perf_counter() - t0
    guesses_per_sec = trials / max(elapsed, 1e-6)
    est = crack_time(256, guesses_per_sec)
    print(f"    Tested {trials} random 256-bit keys in {elapsed:.3f}s ({guesses_per_sec:,.0f} keys/s)")
    print(f"    Expected time to exhaust 2^256 key space at this rate: {est}")


def main():
    print("=== Sinha Open Cryptanalysis & Cracking Walkthrough ===")
    real_key = generate_key()
    target_ct = encrypt("CHALLENGE-FLAG: sinha-v1-aead", key=real_key)

    stage_1_algebraic_probe()
    stage_2_aead_forgery_attempts(target_ct, real_key)
    stage_3_mac_and_hash_attack_attempts()
    stage_4_dictionary_crack_demo()
    stage_5_key_bruteforce_benchmark(target_ct)

    print("\nAll naive attacks blocked.")
    print("Got a real cryptanalytic break? Email PoC -> ishan.kodithuwakku.official@gmail.com")


if __name__ == "__main__":
    main()

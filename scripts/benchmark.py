#!/usr/bin/env python3
"""Sinha benchmark suite (pure-Python, stdlib only).

Prints GitHub-flavoured Markdown (used for release notes).

    python scripts/benchmark.py                 # full run, Markdown to stdout
    python scripts/benchmark.py --quick         # CI smoke run (skips 1 MB, fewer repeats)
    python scripts/benchmark.py --json out.json # also write machine-readable results
    python scripts/benchmark.py --only jwt rsa  # sections: aead kdf rsa jwt

Method: each operation is warmed up, the loop count is auto-scaled so a timing
sample lasts >= ~0.2 s, and several samples are taken.  The *median* is reported
(robust against noisy CI machines) together with the best sample.  Slow
operations (>0.5 s each) are run once or twice instead of being repeated.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import statistics
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable

import sinha

SECTIONS = ("aead", "kdf", "rsa", "jwt")
MB = 1024 * 1024


@dataclass
class Result:
    name: str
    median_ms: float
    best_ms: float
    ops_per_sec: float
    loops: int
    samples: int


def measure(func: Callable[..., Any], *args: Any, quick: bool = False, **kwargs: Any) -> Result:
    """Time ``func(*args, **kwargs)``; auto-scale loops, return median/best per-op time."""
    func(*args, **kwargs)  # warm-up (imports, caches, lazy sub-keys)
    t0 = time.perf_counter()
    func(*args, **kwargs)
    single = max(time.perf_counter() - t0, 1e-9)

    target = 0.05 if quick else 0.2
    if single >= 3.0:
        loops, samples = 1, 1
    elif single >= 0.5:
        loops, samples = 1, 2
    else:
        loops = max(1, min(int(target / single), 200_000))
        samples = 3 if quick else 7

    per_op: list[float] = []
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(samples):
            start = time.perf_counter()
            for _ in range(loops):
                func(*args, **kwargs)
            per_op.append((time.perf_counter() - start) / loops)
    finally:
        if gc_was_enabled:
            gc.enable()

    median = statistics.median(per_op)
    return Result(getattr(func, "__name__", "op"), median * 1e3, min(per_op) * 1e3,
                  1.0 / median, loops, samples)


def fmt_ms(ms: float) -> str:
    if ms >= 100:
        return f"{ms:,.0f} ms"
    if ms >= 1:
        return f"{ms:.2f} ms"
    return f"{ms:.3f} ms"


def table(headers: list[str], rows: list[list[str]]) -> None:
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(":---" for _ in headers) + " |")
    for row in rows:
        print("| " + " | ".join(row) + " |")
    print()


def mbps(size: int, ms: float) -> str:
    return f"{size / MB / (ms / 1e3):,.2f} MB/s" if size and ms > 0 else "-"


def system_info() -> dict[str, str]:
    return {
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": f"{platform.python_version()} ({sys.implementation.name})",
        "cpu": platform.processor() or os.environ.get("RUNNER_NAME", "") or "virtual CPU (CI)",
        "sinha": getattr(sinha, "__version__", "unknown"),
    }


# --------------------------------------------------------------------------
def bench_aead(quick: bool, out: dict) -> None:
    print("### 1. Symmetric Crypto & Hashing (AEAD)\n")
    key = sinha.generate_key()
    sizes = {"Empty": 0, "1 KB": 1024, "100 KB": 100 * 1024}
    if not quick:
        sizes["1 MB"] = MB
    rows = []
    for label, size in sizes.items():
        data = b"x" * size
        ct = sinha.encrypt(data, key=key)
        for op, fn, arg, note in (
            ("`encrypt` (Key Mode)", sinha.encrypt, data, "Sponge AEAD"),
            ("`decrypt` (Key Mode)", sinha.decrypt, ct, "Sponge AEAD"),
            ("`sinha_hash`", sinha.sinha_hash, data, "Streaming sponge"),
        ):
            kw = {} if fn is sinha.sinha_hash else {"key": key}
            r = measure(fn, arg, quick=quick, **kw)
            out[f"aead/{op}/{label}"] = asdict(r)
            rows.append([op, label, fmt_ms(r.median_ms), f"{r.ops_per_sec:,.0f}", mbps(size, r.median_ms), note])
    table(["Operation", "Data Size", "Median / Op", "Ops / Sec", "Throughput", "Notes"], rows)


def bench_kdf(quick: bool, out: dict) -> None:
    print("### 2. KDFs, Rolling Hash & Check Codes\n")
    rows = []
    r = measure(sinha.derive_key, b"password", b"salt123456789012", 8, 1, quick=quick)
    out["kdf/derive_key"] = asdict(r)
    rows.append(["`derive_key` (ROMix)", "logn=8, passes=1", fmt_ms(r.median_ms), f"{r.ops_per_sec:,.1f}", "Memory-hard KDF"])
    roller = sinha.SinhaRoll()
    r = measure(roller.hash, "benchmark-test-string", quick=quick)
    out["kdf/roll"] = asdict(r)
    rows.append(["`SinhaRoll.hash`", "21-char string", fmt_ms(r.median_ms), f"{r.ops_per_sec:,.0f}", "61-bit polynomial hash"])
    coded = sinha.with_check("කඛගඝඞඅආ")
    r = measure(sinha.correct_check, coded, quick=quick)
    out["kdf/check"] = asdict(r)
    rows.append(["`correct_check`", "GF(2^6)", fmt_ms(r.median_ms), f"{r.ops_per_sec:,.0f}", "Single-error correction"])
    table(["Operation", "Parameters", "Median / Op", "Ops / Sec", "Notes"], rows)
    print("> KDF uses `logn=8` so the benchmark stays fast; the production default is `logn=20`.\n")


def bench_rsa(quick: bool, out: dict) -> None:
    print("### 3. RSA Public-Key Crypto (1024-bit, demo size)\n")
    pub, prv = sinha.generate_keypair(1024, unsafe_small=True)
    ct = sinha.encrypt_pk("Hello RSA", pub)
    sig = sinha.sign("Hello RSA", prv)
    jobs = [
        ("`generate_keypair`", sinha.generate_keypair, (1024,), {"unsafe_small": True}, "Random prime search (high variance)"),
        ("`encrypt_pk` (Hybrid)", sinha.encrypt_pk, ("Hello RSA", pub), {}, "OAEP + Sponge AEAD"),
        ("`decrypt_pk` (Hybrid)", sinha.decrypt_pk, (ct, prv), {}, "OAEP + Sponge AEAD"),
        ("`sign` (RSA-PSS)", sinha.sign, ("Hello RSA", prv), {}, "Signature generation"),
        ("`verify` (RSA-PSS)", sinha.verify, ("Hello RSA", sig, pub), {}, "Signature verification"),
    ]
    rows = []
    for label, fn, args, kw, note in jobs:
        r = measure(fn, *args, quick=quick, **kw)
        out[f"rsa/{label}"] = asdict(r)
        rows.append([label, fmt_ms(r.median_ms), f"{r.ops_per_sec:,.1f}", note])
    table(["Operation", "Median / Op", "Ops / Sec", "Notes"], rows)


def bench_jwt(quick: bool, out: dict) -> None:
    from sinha.jwt import SinhaJWT, SinhaKey, decode, encode, recode

    print("### 4. Sinhala-JWT\n")
    key = SinhaKey.generate()
    claims = {"sub": "user-42", "role": "admin"}
    rows = []
    for mode, enc_note, dec_note in (
        ("sign", "MAC authenticated", "MAC verified"),
        ("encrypt", "AEAD encrypted", "AEAD verified & decrypted"),
        ("nested", "Sign, then encrypt", "Decrypt, then verify"),
    ):
        for encoding in ("sinhala", "b64"):
            tok = encode(claims, key, mode=mode, encoding=encoding)
            e = measure(encode, claims, key, mode=mode, encoding=encoding, quick=quick)
            d = measure(decode, tok, key, quick=quick)
            out[f"jwt/encode/{mode}/{encoding}"] = asdict(e)
            out[f"jwt/decode/{mode}/{encoding}"] = asdict(d)
            label = f"{mode.capitalize()} / {encoding}"
            rows.append(["`jwt.encode`", label, fmt_ms(e.median_ms), f"{e.ops_per_sec:,.0f}", f"{len(tok)} chars; {enc_note}"])
            rows.append(["`jwt.decode`", label, fmt_ms(d.median_ms), f"{d.ops_per_sec:,.0f}", dec_note])

    tok = encode(claims, key, encoding="sinhala")
    r = measure(recode, tok, "b64", quick=quick)
    out["jwt/recode"] = asdict(r)
    rows.append(["`jwt.recode`", "Sinhala → ASCII", fmt_ms(r.median_ms), f"{r.ops_per_sec:,.0f}", "No key needed"])

    jwt = SinhaJWT(key, issuer="bench", audience="web")
    pair = jwt.issue_pair("user-42")
    r = measure(jwt.verify, pair.access, quick=quick)
    out["jwt/verify_full"] = asdict(r)
    rows.append(["`SinhaJWT.verify`", "iss + aud + revocation", fmt_ms(r.median_ms), f"{r.ops_per_sec:,.0f}", "Full policy check"])
    table(["Operation", "Mode / Encoding", "Median / Op", "Ops / Sec", "Notes"], rows)


# --------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sinha benchmark suite")
    ap.add_argument("--quick", action="store_true", help="fast smoke run (skips 1 MB, fewer samples)")
    ap.add_argument("--only", nargs="+", choices=SECTIONS, metavar="SECTION", help=f"run only: {', '.join(SECTIONS)}")
    ap.add_argument("--json", metavar="FILE", help="also write results as JSON")
    args = ap.parse_args(argv)

    info = system_info()
    print("## 📊 Sinha Benchmark Results\n")
    print(f"- **Sinha:** {info['sinha']}")
    print(f"- **Platform:** {info['platform']}")
    print(f"- **Python:** {info['python']}")
    print(f"- **Processor:** {info['cpu']}")
    print(f"- **Mode:** {'quick' if args.quick else 'full'}\n")

    results: dict[str, Any] = {}
    failures = 0
    started = time.perf_counter()
    for name, fn in (("aead", bench_aead), ("kdf", bench_kdf), ("rsa", bench_rsa), ("jwt", bench_jwt)):
        if args.only and name not in args.only:
            continue
        try:
            fn(args.quick, results)
        except Exception as exc:  # keep going: one broken section must not hide the rest
            failures += 1
            print(f"> ⚠️ Section `{name}` failed: `{type(exc).__name__}: {exc}`\n")
            print(f"section {name} failed: {exc!r}", file=sys.stderr)

    print("> *Measured with `time.perf_counter` in pure Python (median of several samples). "
          f"Results vary by hardware. Total benchmark time: {time.perf_counter() - started:.0f} s.*")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump({"system": info, "results": results}, handle, indent=2, ensure_ascii=False)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
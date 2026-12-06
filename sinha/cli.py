"""Command-line interface for the Sinha v1.2.0 cryptographic toolkit."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import getpass
import hmac
import os
import sys
from typing import overload

from . import (
    MIN_LOGN,
    PrivateKey,
    SinhaRoll,
    WeakPasswordError,
    __version__,
    calibrate,
    correct_check,
    crack_time,
    decrypt,
    decrypt_pk,
    derive_key,
    encrypt,
    encrypt_pk,
    estimate_entropy,
    export_private,
    export_public,
    fingerprint,
    generate_key,
    generate_keypair,
    generate_passphrase,
    import_private,
    import_public,
    key_fingerprint,
    mac_verify,
    sign as rsa_sign,
    sinha_hash,
    sinha_mac,
    verify as rsa_verify,
    verify_check,
    with_check,
)
from .rsa.keys import SCRYPT_AVAILABLE, SCRYPT_LOGN


def _validate_path(path: str, label: str = "path") -> str:
    if "\x00" in path:
        raise ValueError(f"Invalid {label}: contains null byte")
    return path


def _read_input(
    text: str | None,
    file_path: str | None,
    binary: bool = False,
    *,
    force_text: bool = False,
    file_binary: bool | None = None,
) -> bytes | str:
    if text is not None and file_path is not None:
        raise ValueError("Provide either positional text or --file, not both")
    read_bytes = binary if file_binary is None else file_binary
    if file_path is not None:
        _validate_path(file_path, "file path")
        with open(file_path, "rb") as handle:
            data = handle.read()
        return data if read_bytes else data.decode("utf-8")
    if text is not None:
        if not force_text and "\x00" not in text and os.path.isfile(text):
            with open(text, "rb") as handle:
                data = handle.read()
            return data if read_bytes else data.decode("utf-8")
        return text.encode("utf-8") if binary else text
    if binary:
        return sys.stdin.buffer.read()
    return sys.stdin.read()


def _resolve_password(args: argparse.Namespace) -> str | None:
    if getattr(args, "password", None) is not None:
        return args.password
    env_var = getattr(args, "password_env", None)
    if env_var:
        value = os.environ.get(env_var)
        if value is None:
            raise ValueError(f"Environment variable {env_var!r} is not set")
        return value
    if getattr(args, "prompt_password", False):
        return getpass.getpass("Password: ")
    return None


def _resolve_key(args: argparse.Namespace) -> str | None:
    if getattr(args, "key", None) is not None:
        return args.key
    key_file = getattr(args, "key_file", None)
    if key_file is not None:
        _validate_path(key_file, "key file path")
        with open(key_file, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    return None


def _write_output(output: bytes | str, out_path: str | None = None) -> None:
    if out_path is not None:
        _validate_path(out_path, "output path")
    if isinstance(output, bytes):
        if out_path is not None:
            with open(out_path, "wb") as handle:
                handle.write(output)
            return
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        return
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(output)
        return
    print(output)


def _cmd_keygen(args: argparse.Namespace) -> int:
    print(generate_key(group=args.group))
    return 0


def _cmd_passphrase(args: argparse.Namespace) -> int:
    print(generate_passphrase(bits=args.bits, per_word=args.per_word))
    return 0


def _cmd_encrypt(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    password = _resolve_password(args)
    key = _resolve_key(args)
    token = encrypt(
        data,
        password=password,
        key=key,
        logn=args.logn,
        passes=args.passes,
        group=args.group,
        allow_weak=args.allow_weak,
        unsafe_low_cost=args.unsafe_low_cost,
    )
    _write_output(token, args.out)
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    token = _read_input(
        args.text,
        args.file,
        binary=False,
        force_text=args.as_text,
        file_binary=False,
    )
    password = _resolve_password(args)
    key = _resolve_key(args)
    plaintext = decrypt(
        token,
        password=password,
        key=key,
        logn=args.logn,
        passes=args.passes,
        as_str=not args.bytes,
        unsafe_low_cost=args.unsafe_low_cost,
    )
    _write_output(plaintext, args.out)
    return 0


def _cmd_hash(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    print(sinha_hash(data, letters=args.letters, group=args.group, normalize=not args.no_normalize))
    return 0


def _cmd_hash_file(args: argparse.Namespace) -> int:
    data = _read_input(None, args.file, binary=True)
    print(sinha_hash(data, letters=args.letters, group=args.group, normalize=not args.no_normalize))
    return 0


def _cmd_hash_verify(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    clean_expected = "".join(args.expected_hash.split())
    letters = args.letters if args.letters is not None else (len(clean_expected) or 43)
    computed = sinha_hash(data, letters=letters, group=0, normalize=not args.no_normalize)
    ok = bool(clean_expected) and hmac.compare_digest(
        computed.encode("utf-8"),
        clean_expected.encode("utf-8"),
    )
    print(ok)
    return 0 if ok else 1


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    print(fingerprint(data, letters=args.letters))
    return 0


def _cmd_mac(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    print(sinha_mac(args.key, data, letters=args.letters))
    return 0


def _cmd_mac_verify(args: argparse.Namespace) -> int:
    data = _read_input(
        args.text,
        args.file,
        binary=bool(args.file),
        force_text=args.as_text,
        file_binary=True,
    )
    ok = mac_verify(args.key, data, args.tag, letters=args.letters)
    print(ok)
    return 0 if ok else 1


def _cmd_roll(args: argparse.Namespace) -> int:
    roller = SinhaRoll(seed=args.seed)
    if args.roll_cmd == "hash":
        data = _read_input(
            args.text,
            args.file,
            binary=bool(args.file),
            force_text=args.as_text,
            file_binary=True,
        )
        print(roller.hash(data))
        return 0
    if args.roll_cmd == "bucket":
        data = _read_input(
            args.text,
            args.file,
            binary=bool(args.file),
            force_text=args.as_text,
            file_binary=True,
        )
        print(roller.bucket(data, args.buckets))
        return 0
    if args.roll_cmd == "find":
        print(roller.find_all(args.text, args.pattern))
        return 0
    return 2


def _cmd_check(args: argparse.Namespace) -> int:
    if args.check_cmd == "encode":
        print(with_check(args.text))
        return 0
    if args.check_cmd == "verify":
        ok = verify_check(args.text)
        print(ok)
        return 0 if ok else 1
    if args.check_cmd == "correct":
        fixed, status = correct_check(args.text)
        print(f"{fixed} [{status}]")
        return 0 if status != "uncorrectable" else 1
    return 2


def _cmd_password(args: argparse.Namespace) -> int:
    bits = estimate_entropy(args.password)
    offline = crack_time(bits, 1e10)
    online = crack_time(bits, 100)
    print(f"entropy: {bits:.1f} bits | offline(1e10/s): {offline} | online(100/s): {online}")
    return 0


def _cmd_kdf(args: argparse.Namespace) -> int:
    if args.kdf_cmd == "calibrate":
        logn, passes = calibrate(seconds=args.seconds)
        print(f"logn={logn} passes={passes}")
        return 0
    if args.kdf_cmd == "derive":
        key_bytes = derive_key(
            args.password.encode("utf-8"),
            args.salt.encode("utf-8"),
            args.logn,
            args.passes,
        )
        print(key_bytes.hex())
        return 0
    return 2


def _load_text_arg(value: str | None, label: str) -> str:
    """Return ``value`` itself, or the stripped contents if it names an existing file."""
    if value is None:
        raise ValueError(f"--{label} is required")
    if "\x00" not in value and os.path.isfile(value):
        with open(value, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    return value.strip()


def _ensure_writable(path: str, force: bool) -> None:
    _validate_path(path, "output path")
    if os.path.exists(path) and not force:
        raise ValueError(f"{path} already exists (use --force to overwrite)")


def _write_key_file(path: str, text: str, *, secret: bool, force: bool) -> None:
    """Write a key file; private keys are created with mode 0600."""
    _ensure_writable(path, force)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if secret else 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text + "\n")
    os.chmod(path, 0o600 if secret else 0o644)


def _load_private(args: argparse.Namespace) -> PrivateKey:
    text = _load_text_arg(args.priv, "priv")
    return import_private(
        text,
        _resolve_password(args),
        kdf=args.kdf,
        logn=args.logn,
        passes=args.passes,
        unsafe_low_cost=args.unsafe_low_cost,
    )


def _cmd_rsa(args: argparse.Namespace) -> int:
    if args.rsa_cmd == "keygen":
        _ensure_writable(args.pub_out, args.force)
        _ensure_writable(args.priv_out, args.force)
        password = _resolve_password(args)
        if args.prompt_password and args.password is None and not args.password_env:
            if getpass.getpass("Confirm password: ") != password:
                raise ValueError("Passwords do not match")
        public, private = generate_keypair(args.bits, unsafe_small=args.unsafe_small)
        pub_text = export_public(public, group=args.group)
        if password is not None and (args.kdf == "sinha" or not SCRYPT_AVAILABLE):
            print(
                f"sealing private key with Sinha ROMix (logn={args.logn}, passes={args.passes}); "
                "pure Python, this can take minutes (use --kdf scrypt for speed)...",
                file=sys.stderr,
            )
        priv_text = export_private(
            private,
            password,
            group=args.group,
            kdf=args.kdf,
            scrypt_logn=args.scrypt_logn,
            logn=args.logn,
            passes=args.passes,
            allow_weak=args.allow_weak,
            unsafe_low_cost=args.unsafe_low_cost,
        )
        # Only touch the disk once everything slow has succeeded (no half-written key pairs).
        _write_key_file(args.pub_out, pub_text, secret=False, force=args.force)
        _write_key_file(args.priv_out, priv_text, secret=True, force=args.force)
        if password is None:
            print("warning: private key stored UNENCRYPTED (use -p / --prompt-password)",
                  file=sys.stderr)
        print(f"public key  -> {args.pub_out}")
        print(f"private key -> {args.priv_out}")
        print(f"fingerprint : {key_fingerprint(public)}")
        return 0
    if args.rsa_cmd == "fingerprint":
        public = import_public(_load_text_arg(args.pub, "pub"))
        print(key_fingerprint(public, letters=args.letters, group=args.group))
        return 0
    if args.rsa_cmd == "encrypt":
        public = import_public(_load_text_arg(args.pub, "pub"))
        data = _read_input(args.text, args.file, binary=bool(args.file),
                           force_text=args.as_text, file_binary=True)
        _write_output(encrypt_pk(data, public, group=args.group), args.out)
        return 0
    if args.rsa_cmd == "decrypt":
        token = _read_input(args.text, args.file, binary=False,
                            force_text=args.as_text, file_binary=False)
        plaintext = decrypt_pk(token, _load_private(args), as_str=not args.bytes)
        _write_output(plaintext, args.out)
        return 0
    if args.rsa_cmd == "sign":
        data = _read_input(args.text, args.file, binary=bool(args.file),
                           force_text=args.as_text, file_binary=True)
        _write_output(rsa_sign(data, _load_private(args), group=args.group), args.out)
        return 0
    if args.rsa_cmd == "verify":
        public = import_public(_load_text_arg(args.pub, "pub"))
        data = _read_input(args.text, args.file, binary=bool(args.file),
                           force_text=args.as_text, file_binary=True)
        ok = rsa_verify(data, _load_text_arg(args.sig, "sig"), public)
        print(ok)
        return 0 if ok else 1
    return 2


def run_smoke_test() -> int:
    """Run the built-in self-check demo."""
    print("== hash ==")
    for msg in ["hello world", "ishan", "ශ්‍රී ලංකා", "ආයුබෝවන්"]:
        print(f"{msg:14s} -> {sinha_hash(msg, group=8)}")
    print("fingerprint(ishan):", fingerprint("ishan"))
    tag = sinha_mac("key", "hello")
    print(
        "mac verify:",
        mac_verify("key", "hello", tag),
        "| wrong key:",
        mac_verify("x", "hello", tag),
    )

    print("\n== encrypt/decrypt ==")
    key = generate_key()
    cipher = encrypt("hello world", key=key)
    print("key mode  :", decrypt(cipher, key=key))
    passphrase = generate_passphrase(128)
    print("passphrase:", passphrase)
    cipher = encrypt("ආයුබෝවන්", passphrase, logn=8, unsafe_low_cost=True)
    print("password  :", decrypt(cipher, passphrase, logn=8, unsafe_low_cost=True))

    print("\n== roll & check ==")
    roller = SinhaRoll(seed="demo")
    print("roll bucket:", roller.bucket("කතාවස්", 1009))
    print("find_all   :", roller.find_all("ශ්‍රී ලංකාව ශ්‍රී ලංකා", "ශ්‍රී ලංකා"))

    demo = "කඛගඝඞඅආ"
    coded = with_check(demo)
    print(f"check ok   : {verify_check(coded)} | correct    : {correct_check(coded)}")
    print(f"demo       : {demo}  ->  {coded}  (2 check letters)")

    typo = coded[:3] + ("අ" if coded[3] != "අ" else "ආ") + coded[4:]
    fixed, status = correct_check(typo)
    print(f"with typo  : {typo}")
    print(f"corrected  : {fixed}  [{status}]  restored: {fixed == coded}")

    try:
        with_check("ආයුබෝවන්")
    except ValueError as exc:
        print(f"outside alphabet (expected): {exc}")

    print("\n== rsa (public key) ==")
    public, private = generate_keypair(2048)
    print("fingerprint:", key_fingerprint(public))
    token = encrypt_pk("ආයුබෝවන්", public)
    print("pk decrypt :", decrypt_pk(token, private))
    signature = rsa_sign("pay 100", private)
    print("sig verify :", rsa_verify("pay 100", signature, public),
          "| forged:", rsa_verify("pay 900", signature, public))
    demo_pw = generate_passphrase(128)
    sealed = export_private(private, demo_pw)
    restored = import_private(sealed, demo_pw)
    print("key export :", restored.d == private.d)

    print("\nAll functions OK ✔")
    return 0


def _add_input_args(
    parser: argparse.ArgumentParser,
    positional_help: str = "Input text or file path (omit to read stdin or --file)",
    file_help: str = "Read input from file",
) -> None:
    parser.add_argument("text", nargs="?", help=positional_help)
    parser.add_argument("-f", "--file", help=file_help)
    parser.add_argument("--text", dest="as_text", action="store_true", help="Force positional argument to be treated as literal text even if a matching file exists")


def _add_credential_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-p", "--password", help="Encryption password or passphrase")
    parser.add_argument("--password-env", help="Read password from environment variable")
    parser.add_argument("--prompt-password", action="store_true", help="Prompt for password interactively")
    parser.add_argument("-k", "--key", help="44-letter Sinhala key string")
    parser.add_argument("--key-file", help="Read 44-letter Sinhala key string from file")
    parser.add_argument("--logn", type=int, default=MIN_LOGN, help=f"KDF log2(N) cost (default: {MIN_LOGN})")
    parser.add_argument("--passes", type=int, default=1, help="KDF passes (default: 1)")
    parser.add_argument("--unsafe-low-cost", action="store_true", help="Allow logn >= 8 (tests only)")


def _add_password_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-p", "--password", help="Password protecting the private key file")
    parser.add_argument("--password-env", help="Read password from environment variable")
    parser.add_argument("--prompt-password", action="store_true", help="Prompt for password interactively")
    parser.add_argument("--kdf", choices=("auto", "scrypt", "sinha"), default="auto",
                        help="Key-file password KDF: scrypt is fast (C), sinha is pure-Python ROMix "
                             "(default: auto = scrypt when available; on load, detected from the file)")
    parser.add_argument("--scrypt-logn", type=int, default=SCRYPT_LOGN,
                        help=f"scrypt log2(N), memory = 128*2^N*8 bytes (default: {SCRYPT_LOGN} = 128 MiB)")
    parser.add_argument("--logn", type=int, default=MIN_LOGN, help=f"Sinha KDF log2(N) cost (default: {MIN_LOGN})")
    parser.add_argument("--passes", type=int, default=1, help="Sinha KDF passes (default: 1)")
    parser.add_argument("--unsafe-low-cost", action="store_true", help="Allow Sinha KDF logn >= 8 (tests only)")


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``sinha``."""
    parser = argparse.ArgumentParser(
        prog="sinha",
        description="Sinha experimental Sinhala-encoded cryptographic toolkit CLI.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_keygen = sub.add_parser("keygen", help="Generate a 256-bit Sinhala key")
    p_keygen.add_argument("--group", type=int, default=11, help="Group size (default: 11)")
    p_keygen.set_defaults(func=_cmd_keygen)

    p_pp = sub.add_parser("passphrase", help="Generate a pronounceable passphrase")
    p_pp.add_argument("--bits", type=int, default=128, help="Target entropy bits (default: 128)")
    p_pp.add_argument("--per-word", type=int, default=3, help="Syllables per word (default: 3)")
    p_pp.set_defaults(func=_cmd_passphrase)

    p_enc = sub.add_parser("encrypt", help="Encrypt text or file into Sinhala ciphertext")
    _add_input_args(p_enc, "Plaintext string or file path (omit to read stdin or --file)", "Read input bytes from file")
    p_enc.add_argument("-o", "--out", help="Write ciphertext to file")
    p_enc.add_argument("--group", type=int, default=8, help="Output group size (default: 8)")
    p_enc.add_argument("--allow-weak", action="store_true", help="Allow weak passwords")
    _add_credential_args(p_enc)
    p_enc.set_defaults(func=_cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Decrypt and verify Sinhala ciphertext")
    _add_input_args(p_dec, "Ciphertext string or file path (omit to read stdin or --file)", "Read ciphertext from file")
    p_dec.add_argument("-o", "--out", help="Write decrypted output to file")
    p_dec.add_argument("--bytes", action="store_true", help="Output raw bytes instead of UTF-8 text")
    _add_credential_args(p_dec)
    p_dec.set_defaults(func=_cmd_decrypt)

    p_hash = sub.add_parser("hash", help="Compute sponge hash in Sinhala letters")
    _add_input_args(p_hash, file_help="Hash bytes from file")
    p_hash.add_argument("--letters", type=int, default=43, help="Output letters (default: 43)")
    p_hash.add_argument("--group", type=int, default=0, help="Group size (default: 0)")
    p_hash.add_argument("--no-normalize", action="store_true", help="Disable NFC normalization")
    p_hash.set_defaults(func=_cmd_hash)

    p_hfile = sub.add_parser("hash-file", help="Compute sponge hash of a file (fails if missing)")
    p_hfile.add_argument("file", help="Path to file to hash")
    p_hfile.add_argument("--letters", type=int, default=43, help="Output letters (default: 43)")
    p_hfile.add_argument("--group", type=int, default=0, help="Group size (default: 0)")
    p_hfile.add_argument("--no-normalize", action="store_true", help="Disable NFC normalization")
    p_hfile.set_defaults(func=_cmd_hash_file)

    p_hver = sub.add_parser("hash-verify", help="Verify text or file against an expected Sinhala hash")
    p_hver.add_argument("expected_hash", help="Expected Sinhala hash (grouped or ungrouped)")
    _add_input_args(p_hver, file_help="Verify bytes from file")
    p_hver.add_argument("--letters", type=int, default=None, help="Output letters (default: inferred from expected hash)")
    p_hver.add_argument("--no-normalize", action="store_true", help="Disable NFC normalization")
    p_hver.set_defaults(func=_cmd_hash_verify)

    p_fp = sub.add_parser("fingerprint", help="Compute 8-letter human-comparable fingerprint")
    _add_input_args(p_fp, file_help="Hash bytes from file")
    p_fp.add_argument("--letters", type=int, default=8, help="Output letters (default: 8)")
    p_fp.set_defaults(func=_cmd_fingerprint)

    p_mac = sub.add_parser("mac", help="Compute keyed MAC tag")
    p_mac.add_argument("key", help="MAC key string")
    _add_input_args(p_mac, file_help="Read message bytes from file")
    p_mac.add_argument("--letters", type=int, default=22, help="Tag letters (default: 22)")
    p_mac.set_defaults(func=_cmd_mac)

    p_macv = sub.add_parser("mac-verify", help="Verify keyed MAC tag")
    p_macv.add_argument("key", help="MAC key string")
    p_macv.add_argument("tag", help="Expected MAC tag")
    _add_input_args(p_macv, file_help="Read message bytes from file")
    p_macv.add_argument("--letters", type=int, default=22, help="Tag letters (default: 22)")
    p_macv.set_defaults(func=_cmd_mac_verify)

    p_roll = sub.add_parser("roll", help="Non-cryptographic rolling hash utilities")
    p_roll.add_argument("--seed", default=None, help="Optional deterministic seed")
    roll_sub = p_roll.add_subparsers(dest="roll_cmd", required=True)

    p_rh = roll_sub.add_parser("hash", help="Compute 61-bit rolling hash")
    _add_input_args(p_rh, "Input string or file path", "Input file")
    p_rh.set_defaults(func=_cmd_roll)

    p_rb = roll_sub.add_parser("bucket", help="Map input into [0, buckets)")
    _add_input_args(p_rb, "Input string or file path", "Input file")
    p_rb.add_argument("--buckets", type=int, required=True, help="Number of buckets")
    p_rb.set_defaults(func=_cmd_roll)

    p_rf = roll_sub.add_parser("find", help="Find all occurrences of pattern in text")
    p_rf.add_argument("text", help="Haystack string")
    p_rf.add_argument("pattern", help="Needle string")
    p_rf.set_defaults(func=_cmd_roll)

    p_chk = sub.add_parser("check", help="GF(2^6) Sinhala-alphabet error check/correction")
    chk_sub = p_chk.add_subparsers(dest="check_cmd", required=True)
    for name, help_text in (
        ("encode", "Append 2 check letters"),
        ("verify", "Verify 2-letter check suffix"),
        ("correct", "Correct a single-letter typo"),
    ):
        pc = chk_sub.add_parser(name, help=help_text)
        pc.add_argument("text", help="Sinhala-alphabet string")
        pc.set_defaults(func=_cmd_check)

    p_pw = sub.add_parser("password", help="Estimate password entropy and crack time")
    pw_sub = p_pw.add_subparsers(dest="pw_cmd", required=True)
    p_pw_chk = pw_sub.add_parser("check", help="Score password entropy")
    p_pw_chk.add_argument("password", help="Password to evaluate")
    p_pw_chk.set_defaults(func=_cmd_password)

    p_kdf = sub.add_parser("kdf", help="Memory-hard KDF utilities")
    kdf_sub = p_kdf.add_subparsers(dest="kdf_cmd", required=True)
    p_cal = kdf_sub.add_parser("calibrate", help="Pick (logn, passes) for target runtime")
    p_cal.add_argument("--seconds", type=float, default=2.0, help="Target seconds (default: 2.0)")
    p_cal.set_defaults(func=_cmd_kdf)

    p_drv = kdf_sub.add_parser("derive", help="Derive 32-byte hex key via ROMix")
    p_drv.add_argument("password", help="Password string")
    p_drv.add_argument("salt", help="Salt string")
    p_drv.add_argument("--logn", type=int, default=10, help="log2(N) blocks (default: 10)")
    p_drv.add_argument("--passes", type=int, default=1, help="Number of passes (default: 1)")
    p_drv.set_defaults(func=_cmd_kdf)

    p_rsa = sub.add_parser("rsa", help="Public-key encryption and signatures (RSA-OAEP / RSA-PSS)")
    rsa_sub = p_rsa.add_subparsers(dest="rsa_cmd", required=True)

    p_rk = rsa_sub.add_parser("keygen", help="Generate a key pair into two files")
    p_rk.add_argument("--bits", type=int, default=2048, help="Modulus bits (default: 2048)")
    p_rk.add_argument("--unsafe-small", action="store_true", help="Allow 1024-bit keys (tests only)")
    p_rk.add_argument("--pub-out", required=True, help="Write public key to file")
    p_rk.add_argument("--priv-out", required=True, help="Write private key to file (mode 0600)")
    p_rk.add_argument("--group", type=int, default=8, help="Letter group size (default: 8)")
    p_rk.add_argument("--allow-weak", action="store_true", help="Allow weak key-file passwords")
    p_rk.add_argument("--force", action="store_true", help="Overwrite existing key files")
    _add_password_args(p_rk)
    p_rk.set_defaults(func=_cmd_rsa)

    p_rfp = rsa_sub.add_parser("fingerprint", help="Fingerprint of a public key")
    p_rfp.add_argument("--pub", required=True, help="Public key string or file")
    p_rfp.add_argument("--letters", type=int, default=16, help="Fingerprint letters (default: 16)")
    p_rfp.add_argument("--group", type=int, default=4, help="Group size (default: 4)")
    p_rfp.set_defaults(func=_cmd_rsa)

    p_re = rsa_sub.add_parser("encrypt", help="Encrypt to a public key")
    p_re.add_argument("--pub", required=True, help="Recipient public key string or file")
    _add_input_args(p_re, "Plaintext string or file path (omit to read stdin or --file)", "Read input bytes from file")
    p_re.add_argument("-o", "--out", help="Write ciphertext to file")
    p_re.add_argument("--group", type=int, default=8, help="Output group size (default: 8)")
    p_re.set_defaults(func=_cmd_rsa)

    p_rd = rsa_sub.add_parser("decrypt", help="Decrypt with a private key")
    p_rd.add_argument("--priv", required=True, help="Private key string or file")
    _add_input_args(p_rd, "Ciphertext string or file path (omit to read stdin or --file)", "Read ciphertext from file")
    p_rd.add_argument("-o", "--out", help="Write decrypted output to file")
    p_rd.add_argument("--bytes", action="store_true", help="Output raw bytes instead of UTF-8 text")
    _add_password_args(p_rd)
    p_rd.set_defaults(func=_cmd_rsa)

    p_rs = rsa_sub.add_parser("sign", help="Sign text or a file with a private key")
    p_rs.add_argument("--priv", required=True, help="Private key string or file")
    _add_input_args(p_rs, "Message string or file path (omit to read stdin or --file)", "Read message bytes from file")
    p_rs.add_argument("-o", "--out", help="Write signature to file")
    p_rs.add_argument("--group", type=int, default=8, help="Output group size (default: 8)")
    _add_password_args(p_rs)
    p_rs.set_defaults(func=_cmd_rsa)

    p_rv = rsa_sub.add_parser("verify", help="Verify a signature (exit 0 if valid, 1 if not)")
    p_rv.add_argument("--pub", required=True, help="Signer public key string or file")
    p_rv.add_argument("--sig", required=True, help="Signature string or file")
    _add_input_args(p_rv, "Message string or file path (omit to read stdin or --file)", "Read message bytes from file")
    p_rv.set_defaults(func=_cmd_rsa)

    from .jwt.cli import register as _register_jwt
    _register_jwt(sub)

    p_smoke = sub.add_parser("smoke", help="Run built-in smoke self-test")
    p_smoke.set_defaults(func=lambda _args: run_smoke_test())

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``sinha`` and ``python -m sinha``."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except (WeakPasswordError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

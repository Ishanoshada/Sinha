"""``sinha jwt ...`` command-line interface.

Commands: keygen, keyinfo, encode|sign|encrypt, decode|verify|decrypt,
inspect, recode, rekey, pair.

Security notes
* Prefer ``--key-file`` / ``--key-env`` / ``--key-stdin`` over ``-k``: command
  lines are visible in ``ps`` output and shell history.
* ``keygen --out`` creates the file with mode 0600 and refuses to overwrite.
* Everything printed from a token is escaped (control, bidi and other
  non-printable characters) so a hostile token cannot attack your terminal.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from typing import Any

from ..encoding import generate_key
from .errors import JWTError
from .issuer import SinhaJWT
from .keys import SinhaKey
from .tokens import decode_complete, encode, inspect_unverified, recode

_KEEP = {"\n", "\u200c", "\u200d"}  # newline + Sinhala ZWNJ/ZWJ are legitimate


def _safe(text: str) -> str:
    out = []
    for ch in text:
        if ch in _KEEP or ch.isprintable():
            out.append(ch)
        else:
            cp = ord(ch)
            out.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
    return "".join(out)


def _dump(obj: Any) -> str:
    return _safe(json.dumps(obj, ensure_ascii=False, indent=2))


def _warn(msg: str) -> None:
    print(f"warning: {msg}", file=sys.stderr)


def _read_key_file(path: str) -> str:
    if "\x00" in path:
        raise JWTError("invalid key file path")
    try:
        mode = os.stat(path).st_mode
        if os.name == "posix" and mode & (stat.S_IRWXG | stat.S_IRWXO):
            _warn(f"key file {path} is accessible by other users; run: chmod 600 {path}")
    except OSError:
        pass
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read().strip()


def _resolve_key(args: argparse.Namespace, p: str = "") -> SinhaKey:
    g = lambda name: getattr(args, f"{p}{name}", None)  # noqa: E731
    text: str | None = None
    if g("key_file"):
        text = _read_key_file(g("key_file"))
    elif g("key_env"):
        text = os.environ.get(g("key_env"))
        if text is None:
            raise JWTError(f"environment variable {g('key_env')!r} is not set")
    elif g("key_stdin"):
        text = sys.stdin.readline().strip()
    elif g("key"):
        text = g("key")
        if not getattr(args, "quiet", False):
            _warn("-k/--key exposes the key in the process list and shell history; prefer --key-file")
    elif p == "":
        text = os.environ.get("SINHA_JWT_KEY")
    if not text:
        label = (p.rstrip("_") + " " if p else "")
        raise JWTError(f"no {label}key given: use --key-file, --key-env, --key-stdin (or SINHA_JWT_KEY)")
    return SinhaKey.from_sinha_key(text)


def _claims(args: argparse.Namespace) -> dict[str, Any]:
    if args.claims_file:
        with open(args.claims_file, "r", encoding="utf-8") as handle:
            raw = handle.read()
    elif args.claims == "-":
        raw = sys.stdin.read()
    else:
        raw = args.claims or "{}"
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise JWTError(f"claims are not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise JWTError("claims must be a JSON object")
    return value


def _token_arg(args: argparse.Namespace) -> str:
    return sys.stdin.readline().strip() if args.token == "-" else args.token


# ---------------------------------------------------------------- handlers
def _keygen(args: argparse.Namespace) -> int:
    text = generate_key(group=args.group)
    if args.out:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(args.out, flags, 0o600)  # never overwrite, owner-only
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print(f"key written to {args.out} (mode 0600); fingerprint {SinhaKey.from_sinha_key(text).fingerprint}",
              file=sys.stderr)
    else:
        print(text)
    return 0


def _keyinfo(args: argparse.Namespace) -> int:
    key = _resolve_key(args)
    print(_dump({"fingerprint": key.fingerprint, "bits": 256, "note": "fingerprint is safe to share; the key is not"}))
    return 0


def _encode(args: argparse.Namespace) -> int:
    key = _resolve_key(args)
    enc_key = _resolve_key(args, "enc_") if (args.enc_key_file or args.enc_key_env or args.enc_key) else None
    mode = getattr(args, "forced_mode", None) or args.mode
    print(encode(
        _claims(args), key, mode=mode, encryption_key=enc_key,
        expires_in=None if args.no_exp else args.exp,
        not_before=args.nbf, issuer=args.iss, audience=args.aud,
        subject=args.sub, jti=args.jti, alg=args.alg,
        encoding="b64" if args.ascii else "sinhala",
    ))
    return 0


def _decode(args: argparse.Namespace) -> int:
    key = _resolve_key(args)
    enc_key = _resolve_key(args, "enc_") if (args.enc_key_file or args.enc_key_env or args.enc_key) else None
    accept = getattr(args, "forced_accept", None) or ("signed", "encrypted", "nested")
    try:
        tok = decode_complete(
            _token_arg(args), key, encryption_key=enc_key, accept=accept,
            issuer=args.iss, audience=args.aud, subject=args.sub,
            required=tuple(args.require or ()), max_age=args.max_age,
            require_exp=not args.allow_no_exp, leeway=args.leeway,
        )
    except JWTError as exc:
        if not args.quiet:
            print(f"INVALID: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if args.quiet:
        return 0
    out: Any = tok.claims if args.claims_only else {"kind": tok.kind, "header": tok.header, "claims": tok.claims}
    print(_dump(out))
    return 0


def _inspect(args: argparse.Namespace) -> int:
    print(_dump(inspect_unverified(_token_arg(args))))
    print("# UNVERIFIED - do not trust", file=sys.stderr)
    return 0


def _rekey(args: argparse.Namespace) -> int:
    old, new = _resolve_key(args, "old_"), _resolve_key(args, "new_")
    tok = decode_complete(_token_arg(args), old)
    print(encode(
        tok.claims, new, mode={"signed": "sign", "encrypted": "encrypt", "nested": "nested"}[tok.kind],
        expires_in=None, issued_at=False, encoding="b64" if args.ascii else "sinhala",
    ))
    return 0


def _recode(args: argparse.Namespace) -> int:
    print(recode(_token_arg(args), "sinhala" if args.sinhala else "b64"))
    return 0


def _pair(args: argparse.Namespace) -> int:
    key = _resolve_key(args)
    jwt = SinhaJWT(
        key, mode=args.mode, issuer=args.iss, audience=args.aud,
        access_ttl=args.access_ttl, refresh_ttl=args.refresh_ttl,
        encoding="b64" if args.ascii else "sinhala",
    )
    p = jwt.issue_pair(args.sub, _claims(args))
    print(_dump({"access": p.access, "refresh": p.refresh, "family": p.family,
                 "access_expires_at": p.access_expires_at, "refresh_expires_at": p.refresh_expires_at}))
    return 0


# ---------------------------------------------------------------- parser
def _add_key_opts(sp: argparse.ArgumentParser, flag: str = "key", help_: str = "Sinha key") -> None:
    sp.add_argument(f"--{flag}-file", help=f"file containing the {help_}")
    sp.add_argument(f"--{flag}-env", metavar="VAR", help=f"environment variable holding the {help_}")
    if flag == "key":
        sp.add_argument("--key-stdin", action="store_true", help="read the key from the first stdin line")
        sp.add_argument("-k", "--key", help=f"{help_} on the command line (insecure; visible in ps)")
    else:
        sp.add_argument(f"--{flag}", help=f"{help_} on the command line (insecure)")


def _add_claim_opts(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--claims", help="JSON object, or '-' for stdin")
    sp.add_argument("--claims-file")
    sp.add_argument("--mode", choices=("sign", "encrypt", "nested"), default="sign")
    sp.add_argument("--exp", default="1h", help="lifetime, e.g. 15m, 2h, 7d (default 1h)")
    sp.add_argument("--no-exp", action="store_true", help="omit exp (decoders reject this by default)")
    sp.add_argument("--nbf", help="not-before delay, e.g. 30s")
    sp.add_argument("--iss"); sp.add_argument("--aud"); sp.add_argument("--sub")
    sp.add_argument("--jti", action="store_true", help="add a random jti")
    sp.add_argument("--alg", choices=("SMAC144", "SMAC240"), default="SMAC144")
    sp.add_argument("--ascii", action="store_true", help="base64url instead of Sinhala letters (HTTP-safe)")


def _add_check_opts(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("token", help="token, or '-' to read from stdin")
    sp.add_argument("--iss"); sp.add_argument("--aud"); sp.add_argument("--sub")
    sp.add_argument("--require", action="append", metavar="CLAIM", help="claim that must be present (repeatable)")
    sp.add_argument("--max-age", help="reject tokens issued longer ago than this (e.g. 10m)")
    sp.add_argument("--leeway", default=0, help="clock-skew allowance (e.g. 30s)")
    sp.add_argument("--allow-no-exp", action="store_true")
    sp.add_argument("--claims-only", action="store_true", help="print only the claims object")
    sp.add_argument("-q", "--quiet", action="store_true", help="no output; exit status only (0 valid / 1 invalid)")
    _add_key_opts(sp)
    _add_key_opts(sp, "enc-key", "encryption key (nested/encrypted tokens; default: same as --key)")


def register(sub: Any) -> None:
    """Attach the ``jwt`` command group to the top-level subparsers."""
    p = sub.add_parser("jwt", help="Sinhala-JWT: signed / encrypted tokens (MAC + AEAD)")
    js = p.add_subparsers(dest="jwt_cmd", required=True, metavar="COMMAND")

    k = js.add_parser("keygen", help="Generate a Sinha key for JWTs")
    k.add_argument("--group", type=int, default=11)
    k.add_argument("--out", help="write key to FILE (mode 0600, never overwrites)")
    k.set_defaults(func=_keygen)

    ki = js.add_parser("keyinfo", help="Show the public fingerprint of a key")
    _add_key_opts(ki)
    ki.set_defaults(func=_keyinfo)

    for name, forced, text in (
        ("encode", None, "Issue a token (any mode)"),
        ("sign", "sign", "Issue a signed token (readable payload, MAC)"),
        ("encrypt", "encrypt", "Issue an encrypted token (opaque payload, AEAD)"),
    ):
        e = js.add_parser(name, help=text)
        _add_claim_opts(e)
        _add_key_opts(e)
        _add_key_opts(e, "enc-key", "encryption key for nested mode")
        e.set_defaults(func=_encode, forced_mode=forced)

    for name, accept, text in (
        ("decode", None, "Verify/decrypt any token (exit 1 if invalid)"),
        ("verify", ("signed",), "Verify a signed token only"),
        ("decrypt", ("encrypted", "nested"), "Decrypt an encrypted/nested token only"),
    ):
        d = js.add_parser(name, help=text)
        _add_check_opts(d)
        d.set_defaults(func=_decode, forced_accept=accept)

    i = js.add_parser("inspect", help="Show header (and signed claims) WITHOUT verifying")
    i.add_argument("token", help="token, or '-' for stdin")
    i.set_defaults(func=_inspect)

    r = js.add_parser("rekey", help="Re-issue a valid token under a new key (key rotation)")
    r.add_argument("token", help="token, or '-' for stdin")
    r.add_argument("--ascii", action="store_true")
    _add_key_opts(r, "old-key", "OLD key")
    _add_key_opts(r, "new-key", "NEW key")
    r.set_defaults(func=_rekey)

    rc = js.add_parser("recode", help="Convert a token between Sinhala letters and ASCII (no key needed)")
    rc.add_argument("token", help="token, or '-' for stdin")
    rc.add_argument("--sinhala", action="store_true", help="output Sinhala letters (default: ASCII base64url)")
    rc.set_defaults(func=_recode)

    pr = js.add_parser("pair", help="Issue an access + refresh token pair")
    pr.add_argument("--sub", required=True)
    pr.add_argument("--claims"); pr.add_argument("--claims-file")
    pr.add_argument("--iss"); pr.add_argument("--aud")
    pr.add_argument("--mode", choices=("sign", "encrypt", "nested"), default="sign")
    pr.add_argument("--access-ttl", default="15m"); pr.add_argument("--refresh-ttl", default="7d")
    pr.add_argument("--ascii", action="store_true")
    _add_key_opts(pr)
    pr.set_defaults(func=_pair)

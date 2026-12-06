"""RSA key objects, key generation, and Sinhala-letter key import/export."""

from __future__ import annotations

import hashlib
import os
import struct

from ..cipher import MIN_BITS as PASSWORD_MIN_BITS
from ..cipher import _wrap, decrypt, encrypt
from ..core import TAG_LEN, xof
from ..encoding import _ct_eq, _from_letters, _group, _to_letters
from ..hashing import sinha_hash
from ..kdf import MIN_LOGN, WeakPasswordError, estimate_entropy
from .constants import D_KEYCHK, E, HARD_MIN_BITS, MIN_BITS, SinhaRSAError
from .primes import gcd, gen_prime, is_prime


class PublicKey:
    """RSA public key (n, e)."""

    __slots__ = ("n", "e", "size")

    def __init__(self, n: int, e: int = E) -> None:
        self.n: int = n
        self.e: int = e
        self.size: int = (n.bit_length() + 7) // 8        # modulus length in bytes

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    def __repr__(self) -> str:
        return f"<SinhaRSA PublicKey {self.bits} bits>"


class PrivateKey:
    """RSA private key with CRT parameters. Raw operations are blinded and fault-checked."""

    __slots__ = ("p", "q", "d", "dp", "dq", "qinv", "public")

    def __init__(self, p: int, q: int, e: int = E) -> None:
        if p < q:
            p, q = q, p
        self.p: int = p
        self.q: int = q
        lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)          # Carmichael lambda(n)
        self.d: int = pow(e, -1, lam)
        self.dp: int = self.d % (p - 1)
        self.dq: int = self.d % (q - 1)
        self.qinv: int = pow(q, -1, p)
        self.public: PublicKey = PublicKey(p * q, e)

    def __repr__(self) -> str:
        return f"<SinhaRSA PrivateKey {self.public.bits} bits (secret hidden)>"

    def _raw(self, c: int) -> int:
        """Compute c^d mod n via CRT, with base blinding and a Bellcore fault check."""
        n, e = self.public.n, self.public.e
        while True:
            r = int.from_bytes(os.urandom(self.public.size), "big") % n
            if r > 1 and gcd(r, n) == 1:
                break
        blinded = c * pow(r, e, n) % n
        m1 = pow(blinded % self.p, self.dp, self.p)
        m2 = pow(blinded % self.q, self.dq, self.q)
        h = self.qinv * (m1 - m2) % self.p
        m = (m2 + h * self.q) % n
        if pow(m, e, n) != blinded:
            raise SinhaRSAError("internal fault")
        return m * pow(r, -1, n) % n


def generate_keypair(bits: int = MIN_BITS, *, unsafe_small: bool = False) -> tuple[PublicKey, PrivateKey]:
    """Return ``(PublicKey, PrivateKey)``. ``bits`` must be a multiple of 16."""
    if bits % 16:
        raise ValueError("bits must be a multiple of 16")
    if bits < HARD_MIN_BITS or (bits < MIN_BITS and not unsafe_small):
        raise ValueError(
            f"bits must be >= {MIN_BITS} (unsafe_small=True allows >= {HARD_MIN_BITS}, tests only)"
        )
    half = bits // 2
    while True:
        p, q = gen_prime(half), gen_prime(half)
        if p != q and abs(p - q) >> (half - 100):
            break
    private = PrivateKey(p, q)
    return private.public, private


# -- key text encoding: Sinhala letters, length-prefixed, with 4-byte checksum -------------

def _i2b(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    return struct.pack(">H", len(raw)) + raw


def _pack(tag: bytes, *ints: int) -> bytes:
    body = tag + b"".join(_i2b(i) for i in ints)
    raw = struct.pack(">I", len(body)) + body + xof(body, 4, D_KEYCHK)
    return raw + b"\x00" * (-len(raw) % 3)


def _unpack(raw: bytes, tag: bytes) -> list[int]:
    try:
        (length,) = struct.unpack(">I", raw[:4])
        body, check = raw[4:4 + length], raw[4 + length:8 + length]
        if (len(check) != 4 or any(raw[8 + length:])
                or not _ct_eq(check, xof(body, 4, D_KEYCHK)) or not body.startswith(tag)):
            raise ValueError
        ints, i = [], len(tag)
        while i < len(body):
            (size,) = struct.unpack(">H", body[i:i + 2])
            ints.append(int.from_bytes(body[i + 2:i + 2 + size], "big"))
            i += 2 + size
        return ints
    except Exception:
        raise ValueError("Key එක වැරදියි (format/checksum)") from None


def export_public(public: PublicKey, group: int = 8) -> str:
    """Encode a public key as grouped Sinhala letters."""
    return _group(_to_letters(_pack(b"SPUB1", public.n, public.e)), group)


def import_public(text: str) -> PublicKey:
    """Parse a public key produced by :func:`export_public`."""
    ints = _unpack(_from_letters(text), b"SPUB1")
    if len(ints) != 2:
        raise ValueError("Public key එක වැරදියි")
    n, e = ints
    if e != E or n.bit_length() % 16 or n.bit_length() < HARD_MIN_BITS or n % 2 == 0:
        raise ValueError("Public key එක වැරදියි")
    return PublicKey(n, e)


# -- private key sealing -------------------------------------------------------------------
#  kdf="scrypt": hashlib.scrypt (C speed, ~0.4 s) -> Sinha duplex AEAD.   Format:
#                "SKS1" | log2N (1 byte) | salt(16) | nonce(16) | AEAD(key blob) | tag(16)
#  kdf="sinha" : pure-Python ROMix via encrypt()/decrypt() (very slow at the logn >= 20 floor).

SCRYPT_AVAILABLE: bool = hasattr(hashlib, "scrypt")
SEAL_TAG: bytes = b"SKS1"
SCRYPT_LOGN: int = 17                  # N = 2^17, r = 8  ->  128 MiB (OWASP-recommended scrypt cost)
SCRYPT_MIN_LOGN: int = 15
SCRYPT_MAX_LOGN: int = 22
_SCRYPT_R: int = 8


def _scrypt_key(password: str, salt: bytes, log_n: int) -> bytes:
    n = 1 << log_n
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=_SCRYPT_R, p=1,
                          maxmem=256 * n * _SCRYPT_R, dklen=32)


def _resolve_kdf(kdf: str) -> str:
    if kdf == "auto":
        return "scrypt" if SCRYPT_AVAILABLE else "sinha"
    if kdf not in ("scrypt", "sinha"):
        raise ValueError("kdf must be 'auto', 'scrypt' or 'sinha'")
    if kdf == "scrypt" and not SCRYPT_AVAILABLE:
        raise ValueError("hashlib.scrypt is not available in this Python/OpenSSL build")
    return kdf


def _check_scrypt_logn(log_n: int) -> None:
    if not SCRYPT_MIN_LOGN <= log_n <= SCRYPT_MAX_LOGN:
        raise ValueError(f"scrypt logn must be {SCRYPT_MIN_LOGN}..{SCRYPT_MAX_LOGN}")


def _seal_scrypt(raw: bytes, password: str, log_n: int, allow_weak: bool) -> bytes:
    _check_scrypt_logn(log_n)
    if not allow_weak:
        bits = estimate_entropy(password)
        if bits < PASSWORD_MIN_BITS:
            raise WeakPasswordError(
                f"Password එක දුර්වලයි (≈{bits:.0f} bits < {PASSWORD_MIN_BITS}). "
                "generate_passphrase() භාවිතා කරන්න."
            )
    head = SEAL_TAG + bytes([log_n])
    salt, nonce = os.urandom(16), os.urandom(16)
    raw += b"\x00" * (-(len(head) + 32 + len(raw) + TAG_LEN) % 3)      # total divisible by 3
    ciphertext, tag = _wrap(_scrypt_key(password, salt, log_n), nonce,
                            head + salt + nonce, raw, False)
    return head + salt + nonce + ciphertext + tag


def _unseal_scrypt(blob: bytes, password: str) -> bytes:
    if len(blob) < 5 + 32 + TAG_LEN + 3:
        raise ValueError("Private key එක වැරදියි")
    head, salt, nonce = blob[:5], blob[5:21], blob[21:37]
    ciphertext, tag = blob[37:-TAG_LEN], blob[-TAG_LEN:]
    log_n = head[4]
    _check_scrypt_logn(log_n)                      # file-controlled cost: bounded
    plain, expected = _wrap(_scrypt_key(password, salt, log_n), nonce,
                            head + salt + nonce, ciphertext, True)
    if not _ct_eq(tag, expected):
        raise ValueError("Decryption fail - password වැරදියි හෝ key file වෙනස් කර ඇත")
    return plain


def export_private(
    private: PrivateKey,
    password: str | None = None,
    *,
    group: int = 8,
    kdf: str = "auto",
    scrypt_logn: int = SCRYPT_LOGN,
    logn: int = MIN_LOGN,
    passes: int = 1,
    allow_weak: bool = False,
    unsafe_low_cost: bool = False,
) -> str:
    """Encode a private key; with ``password`` it is sealed.

    ``kdf``: "auto" (scrypt if available, else Sinha ROMix), "scrypt", or "sinha".
    ``logn`` / ``passes`` / ``unsafe_low_cost`` apply only to kdf="sinha".
    """
    raw = _pack(b"SPRV1", private.p, private.q)
    if password is None:
        return _group(_to_letters(raw), group)
    if _resolve_kdf(kdf) == "scrypt":
        return _group(_to_letters(_seal_scrypt(raw, password, scrypt_logn, allow_weak)), group)
    return encrypt(raw, password, logn=logn, passes=passes, group=group,
                   allow_weak=allow_weak, unsafe_low_cost=unsafe_low_cost)


def import_private(
    text: str,
    password: str | None = None,
    *,
    kdf: str = "auto",
    logn: int = MIN_LOGN,
    passes: int = 1,
    unsafe_low_cost: bool = False,
) -> PrivateKey:
    """Parse a private key produced by :func:`export_private`.

    kdf="auto" detects an scrypt-sealed file by its header and otherwise fails fast; a key
    sealed with Sinha ROMix must be opened with kdf="sinha" and the same logn/passes.
    """
    if kdf not in ("auto", "scrypt", "sinha"):
        raise ValueError("kdf must be 'auto', 'scrypt' or 'sinha'")
    blob = _from_letters(text)
    sealed = blob[:4] == SEAL_TAG
    if password is None:
        if sealed:
            raise ValueError("Private key එක password-protected (password දෙන්න)")
        raw = blob
    elif kdf == "scrypt" or (kdf == "auto" and sealed):
        raw = _unseal_scrypt(blob, password)
    else:
        if kdf == "auto":
            try:                                   # fail fast; never start a slow KDF by guessing
                _unpack(blob, b"SPRV1")
            except ValueError:
                raise ValueError(
                    "scrypt-sealed key එකක් නොවේ (header වැරදියි / file වෙනස් වී ඇත). "
                    "Sinha ROMix වලින් seal කළ key එකක් නම් kdf='sinha' (--kdf sinha) සහ "
                    "එම logn/passes දෙන්න."
                ) from None
            raise ValueError("Key file එක password-protected නොවේ (-p ඉවත් කරන්න)")
        raw = decrypt(text, password, logn=logn, passes=passes, as_str=False,
                      unsafe_low_cost=unsafe_low_cost)
    ints = _unpack(raw, b"SPRV1")
    if len(ints) != 2:
        raise ValueError("Private key එක වැරදියි")
    p, q = ints
    bits = (p * q).bit_length()
    if (p == q or bits % 16 or bits < HARD_MIN_BITS
            or gcd(p - 1, E) != 1 or gcd(q - 1, E) != 1
            or not (is_prime(p, 8) and is_prime(q, 8))):
        raise ValueError("Private key එක වැරදියි")
    return PrivateKey(p, q)


def key_fingerprint(public: PublicKey, letters: int = 16, group: int = 4) -> str:
    """Short Sinhala fingerprint of a public key; compare out-of-band to authenticate it."""
    return _group(sinha_hash(_pack(b"SPUB1", public.n, public.e), letters), group)

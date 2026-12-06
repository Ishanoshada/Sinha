"""Tests for Sinhala-JWT (sinha.jwt).  Run: python -m pytest tests/test_jwt.py -v
(or ``python -m unittest tests.test_jwt``)."""

from __future__ import annotations

import json
import random
import threading
import unittest

from sinha import generate_key
from sinha.cli import main as cli_main
from sinha.jwt import (
    DecodeError, DecryptionError, ExpiredTokenError, ImmatureTokenError,
    InvalidAudienceError, InvalidClaimError, InvalidIssuerError, InvalidKeyError,
    InvalidSignatureError, InvalidSubjectError, InvalidTokenError, JWTError, KeyRing,
    MissingClaimError, ReplayError, RevocationList, RevokedTokenError, SinhaJWT,
    SinhaKey, UnknownKeyIdError, UnsupportedAlgorithmError, extract_bearer, recode, decode, decode_complete, decrypt, encode,
    encrypt, inspect_unverified, parse_duration, sign, verify_signature,
)
from sinha.jwt.codec import seg_decode, seg_encode

NOW = 1_800_000_000
KEY = SinhaKey.from_bytes(bytes(range(32)))
KEY2 = SinhaKey.from_bytes(bytes(range(1, 33)))
MODES = ("sign", "encrypt", "nested")
ENCS = ("sinhala", "b64")


def mutate(token: str, idx: int, enc: str) -> str:
    alphabet = ("අආඇඈඉ" if enc == "sinhala" else "ABCabc012-_")
    ch = token[idx]
    repl = next(c for c in alphabet if c != ch)
    return token[:idx] + repl + token[idx + 1:]


class CodecTests(unittest.TestCase):
    def test_roundtrip_all_lengths(self):
        for enc in ENCS:
            for n in range(0, 40):
                data = bytes(random.randrange(256) for _ in range(n))
                self.assertEqual(seg_decode(seg_encode(data, enc), enc), data)

    def test_exact_requires_multiple_of_three(self):
        self.assertEqual(seg_decode(seg_encode(b"abc", "sinhala", exact=True), "sinhala", exact=True), b"abc")
        with self.assertRaises(ValueError):
            seg_encode(b"ab", "sinhala", exact=True)

    def test_strict_rejections(self):
        for bad in ("ABC", "A", "ab cd", "ab=="):
            with self.assertRaises(DecodeError):
                seg_decode(bad, "b64")
        with self.assertRaises(DecodeError):
            seg_decode("අආඇ", "sinhala")          # length not multiple of 4
        with self.assertRaises(DecodeError):
            seg_decode("hello world", "sinhala")

    def test_b64_noncanonical_trailing_bits(self):
        with self.assertRaises(DecodeError):
            seg_decode("QR", "b64")  # 'Q','R' differ only in unused bits of 'A'


class SignTests(unittest.TestCase):
    def test_roundtrip_both_encodings(self):
        for enc in ENCS:
            tok = encode({"a": 1, "name": "ශ්‍රී ලංකා"}, KEY, encoding=enc, now=NOW)
            claims = decode(tok, KEY, now=NOW + 5)
            self.assertEqual(claims["name"], "ශ්‍රී ලංකා")
            self.assertEqual(claims["iat"], NOW)
            self.assertEqual(claims["exp"], NOW + 3600)

    def test_ascii_token_is_ascii(self):
        self.assertTrue(encode({"x": 1}, KEY, encoding="b64").isascii())

    def test_payload_is_readable_but_unforgeable(self):
        tok = encode({"role": "user"}, KEY, now=NOW)
        info = inspect_unverified(tok)
        self.assertEqual(info["claims"]["role"], "user")
        self.assertFalse(info["verified"])

    def test_wrong_key(self):
        tok = encode({}, KEY, now=NOW)
        with self.assertRaises(InvalidSignatureError):
            decode(tok, KEY2, now=NOW)

    def test_every_position_tamper_detected(self):
        for enc in ENCS:
            tok = encode({"r": "u"}, KEY, encoding=enc, now=NOW)
            for i, ch in enumerate(tok):
                if ch == ".":
                    continue
                with self.assertRaises(JWTError, msg=f"{enc}@{i}"):
                    decode(mutate(tok, i, enc), KEY, now=NOW)

    def test_segment_swap_and_truncate(self):
        a = encode({"u": "a"}, KEY, now=NOW)
        b = encode({"u": "b"}, KEY, now=NOW)
        ha, pa, ta = a.split("."); hb, pb, tb = b.split(".")
        with self.assertRaises(InvalidSignatureError):
            decode(f"{ha}.{pb}.{ta}", KEY, now=NOW)
        for bad in (a[:-4], a + "x", a.rsplit(".", 1)[0], a + ".extra", "", ".", ".."):
            with self.assertRaises(JWTError):
                decode(bad, KEY, now=NOW)

    def test_alg_confusion_and_none(self):
        tok = encode({}, KEY, now=NOW)
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(tok, KEY, algorithms=("SMAC240",), now=NOW)
        # forged header with alg none and empty-ish tag
        h = seg_encode(json.dumps({"alg": "none", "typ": "SJWT"}).encode(), "b64")
        p = seg_encode(b'{"exp":9999999999}', "b64")
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(f"{h}.{p}.AAAA", KEY, now=NOW)

    def test_alg_240(self):
        tok = encode({}, KEY, alg="SMAC240", now=NOW)
        self.assertEqual(decode(tok, KEY, now=NOW)["iat"], NOW)
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(tok, KEY, algorithms=("SMAC144",), now=NOW)

    def test_reserved_headers_blocked(self):
        with self.assertRaises(ValueError):
            sign({}, KEY, headers={"alg": "none"})

    def test_custom_header_survives(self):
        tok = sign({"exp": NOW + 9}, KEY, headers={"ver": 3})
        hdr, _ = verify_signature(tok, KEY)
        self.assertEqual(hdr["ver"], 3)

    def test_mac_and_enc_subkeys_differ(self):
        self.assertNotEqual(KEY.mac_key, KEY.enc_key)
        self.assertNotIn(bytes(range(32)), (KEY.mac_key, KEY.enc_key))


class EncryptTests(unittest.TestCase):
    def test_roundtrip_and_opaque(self):
        for enc in ENCS:
            tok = encode({"secret": "SECRET-VALUE-123"}, KEY, mode="encrypt", encoding=enc, now=NOW)
            self.assertNotIn("SECRET-VALUE", tok)
            self.assertEqual(decode(tok, KEY, now=NOW)["secret"], "SECRET-VALUE-123")
            self.assertNotIn("claims", inspect_unverified(tok))

    def test_wrong_key(self):
        tok = encode({}, KEY, mode="encrypt", now=NOW)
        with self.assertRaises(DecryptionError):
            decode(tok, KEY2, now=NOW)

    def test_every_position_tamper_detected(self):
        for enc in ENCS:
            tok = encode({"k": "v"}, KEY, mode="encrypt", encoding=enc, now=NOW)
            for i, ch in enumerate(tok):
                if ch == ".":
                    continue
                with self.assertRaises(JWTError, msg=f"{enc}@{i}"):
                    decode(mutate(tok, i, enc), KEY, now=NOW)

    def test_nonce_randomised(self):
        a, b = (encode({"k": 1}, KEY, mode="encrypt", now=NOW) for _ in range(2))
        self.assertNotEqual(a, b)

    def test_header_bound_as_ad(self):
        tok = encode({}, KEY, mode="encrypt", headers={"x": 1}, now=NOW)
        h, rest = tok.split(".", 1)
        other = encode({}, KEY, mode="encrypt", headers={"x": 2}, now=NOW).split(".", 1)[0]
        with self.assertRaises(DecryptionError):
            decode(f"{other}.{rest}", KEY, now=NOW)

    def test_raw_bytes_and_big_payload(self):
        blob = bytes(random.randrange(256) for _ in range(5000))
        tok = encrypt(blob, KEY, encoding="b64")
        _, plain = decrypt(tok, KEY)
        self.assertEqual(plain, blob)

    def test_padme_hides_exact_length(self):
        lens = {len(encrypt(b"x" * n, KEY, encoding="b64")) for n in range(1, 40)}
        self.assertLessEqual(len(lens), 3)

    def test_sign_token_not_accepted_as_encrypted_only(self):
        tok = encode({}, KEY, now=NOW)
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(tok, KEY, accept=("encrypted",), now=NOW)

    def test_encrypted_only_rejected_when_signature_required(self):
        tok = encode({}, KEY, mode="encrypt", now=NOW)
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(tok, KEY, accept=("signed", "nested"), now=NOW)


class NestedTests(unittest.TestCase):
    def test_roundtrip_separate_keys(self):
        tok = encode({"a": 1}, KEY, mode="nested", encryption_key=KEY2, now=NOW)
        tc = decode_complete(tok, KEY, encryption_key=KEY2, now=NOW)
        self.assertEqual(tc.kind, "nested")
        self.assertEqual(tc.inner_header["typ"], "SJWT")
        with self.assertRaises(DecryptionError):
            decode(tok, KEY, now=NOW)  # needs the encryption key

    def test_inner_signed_with_other_key_rejected(self):
        inner = sign({"exp": NOW + 99}, KEY2, encoding="b64")
        outer = encrypt(inner, KEY, headers=None, _cty="SJWT")
        with self.assertRaises(InvalidSignatureError):
            decode(outer, KEY, now=NOW)

    def test_inner_ascii_keeps_it_small(self):
        tok = encode({"a": 1}, KEY, mode="nested", now=NOW)
        self.assertLess(len(tok), 700)


class ClaimTests(unittest.TestCase):
    def make(self, **kw):
        return encode(kw.pop("claims", {}), KEY, now=NOW, **kw)

    def test_expiry_and_leeway(self):
        tok = self.make(expires_in=60)
        decode(tok, KEY, now=NOW + 59)
        with self.assertRaises(ExpiredTokenError):
            decode(tok, KEY, now=NOW + 60)
        decode(tok, KEY, now=NOW + 70, leeway=15)

    def test_nbf_iat_future(self):
        tok = self.make(not_before="1m")
        with self.assertRaises(ImmatureTokenError):
            decode(tok, KEY, now=NOW + 10)
        decode(tok, KEY, now=NOW + 61)
        with self.assertRaises(ImmatureTokenError):
            decode(tok, KEY, now=NOW - 100)

    def test_require_exp_default(self):
        tok = self.make(expires_in=None)
        with self.assertRaises(MissingClaimError):
            decode(tok, KEY, now=NOW)
        self.assertIn("iat", decode(tok, KEY, now=NOW, require_exp=False))

    def test_issuer_audience_subject(self):
        tok = self.make(issuer="api", audience=["web", "ios"], subject="u1")
        decode(tok, KEY, now=NOW, issuer="api", audience="ios", subject="u1")
        with self.assertRaises(InvalidIssuerError):
            decode(tok, KEY, now=NOW, issuer="other", audience="web")
        with self.assertRaises(InvalidAudienceError):
            decode(tok, KEY, now=NOW, issuer="api", audience="android")
        with self.assertRaises(InvalidAudienceError):
            decode(tok, KEY, now=NOW)          # aud present, none expected
        with self.assertRaises(InvalidSubjectError):
            decode(tok, KEY, now=NOW, audience="web", subject="u2")
        with self.assertRaises(MissingClaimError):
            decode(self.make(), KEY, now=NOW, audience="web")

    def test_max_age_and_required(self):
        tok = self.make(expires_in="1d")
        with self.assertRaises(ExpiredTokenError):
            decode(tok, KEY, now=NOW + 120, max_age=60)
        with self.assertRaises(MissingClaimError):
            decode(tok, KEY, now=NOW, required=("role",))

    def test_malformed_claim_types(self):
        for bad in ({"exp": "soon"}, {"exp": True}, {"nbf": None}, {"aud": 5}, {"iss": 3}):
            tok = sign(bad, KEY)
            with self.assertRaises(InvalidClaimError, msg=str(bad)):
                decode(tok, KEY, now=NOW, require_exp=False, audience="x")

    def test_json_hardening(self):
        for raw in (b'{"a":1,"a":2}', b'{"exp":NaN}', b"[1]", b"\xff\xfe", b"nope"):
            with self.assertRaises(DecodeError):
                decode(sign(raw, KEY), KEY, now=NOW, require_exp=False)

    def test_explicit_claims_win(self):
        tok = encode({"exp": NOW + 5, "iss": "mine"}, KEY, issuer="x", expires_in=999, now=NOW)
        c = decode(tok, KEY, now=NOW)
        self.assertEqual((c["exp"], c["iss"]), (NOW + 5, "mine"))

    def test_duration_parser(self):
        self.assertEqual(parse_duration("1h30m"), 5400)
        self.assertEqual(parse_duration("2d"), 172800)
        self.assertEqual(parse_duration(90), 90)
        for bad in ("", "abc", "-5", "5x", True, float("nan")):
            with self.assertRaises((ValueError, TypeError)):
                parse_duration(bad)

    def test_size_limit(self):
        with self.assertRaises(DecodeError):
            decode("A" * 100, KEY, max_size=50)


class KeyTests(unittest.TestCase):
    def test_sinha_key_text_roundtrip(self):
        text = generate_key()
        k = SinhaKey.from_sinha_key(text)
        self.assertEqual(SinhaKey.from_sinha_key(k.to_sinha_key()), k)
        tok = encode({}, text, now=NOW)       # plain string key accepted
        decode(tok, text, now=NOW)

    def test_bad_keys(self):
        for bad in ("not a key", b"short", 12, None):
            with self.assertRaises(InvalidKeyError):
                encode({}, bad)  # type: ignore[arg-type]
        with self.assertRaises(InvalidKeyError):
            SinhaKey.from_sinha_key(generate_key()[:-2] + "කක")

    def test_password_key(self):
        k = SinhaKey.from_password("correct horse battery staple", b"s" * 16, logn=8, unsafe_low_cost=True)
        k2 = SinhaKey.from_password("correct horse battery staple", b"s" * 16, logn=8, unsafe_low_cost=True)
        self.assertEqual(k, k2)

    def test_repr_hides_secret(self):
        self.assertNotIn(bytes(range(32)).hex(), repr(KEY))
        self.assertIn("fingerprint", repr(KEY))

    def test_keyring_rotation(self):
        old = SinhaKey.generate("2026-01")
        ring = KeyRing(old)
        tok_old = encode({}, ring)
        new = SinhaKey.generate("2026-06")
        ring.add(new, primary=True)
        tok_new = encode({}, ring)
        self.assertEqual(inspect_unverified(tok_old)["header"]["kid"], "2026-01")
        self.assertEqual(inspect_unverified(tok_new)["header"]["kid"], "2026-06")
        decode(tok_old, ring); decode(tok_new, ring)
        ring.remove("2026-01")
        with self.assertRaises(UnknownKeyIdError):
            decode(tok_old, ring)

    def test_kid_cannot_redirect_to_wrong_key(self):
        a, b = SinhaKey.generate("a"), SinhaKey.generate("b")
        ring = KeyRing(a, b)
        tok = encode({}, a)                         # kid=a
        h, p, t = tok.split(".")
        forged_h = seg_encode(json.dumps({"alg": "SMAC144", "typ": "SJWT", "kid": "b"}).encode(), "sinhala")
        with self.assertRaises(JWTError):
            decode(f"{forged_h}.{p}.{t}", ring)

    def test_callable_key_resolver(self):
        tok = encode({}, KEY, now=NOW)
        self.assertEqual(decode(tok, lambda hdr: KEY, now=NOW)["iat"], NOW)

    def test_ring_without_kid_tries_all(self):
        tok = encode({}, KEY2, now=NOW)          # no kid in header
        decode(tok, KeyRing(KEY, KEY2), now=NOW)


class RevocationTests(unittest.TestCase):
    def test_revoke_and_expire(self):
        t = [100.0]
        rl = RevocationList(clock=lambda: t[0])
        rl.revoke("x", until=150)
        self.assertTrue(rl.is_revoked("x"))
        t[0] = 151
        self.assertFalse(rl.is_revoked("x"))

    def test_consume_atomic_under_threads(self):
        rl = RevocationList()
        wins = []
        def worker():
            if rl.consume("one"):
                wins.append(1)
        ts = [threading.Thread(target=worker) for _ in range(32)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(len(wins), 1)

    def test_decode_honours_revocations(self):
        rl = RevocationList()
        tok = encode({}, KEY, jti="abc", now=NOW)
        decode(tok, KEY, now=NOW, revocations=rl)
        rl.revoke("abc")
        with self.assertRaises(RevokedTokenError):
            decode(tok, KEY, now=NOW, revocations=rl)


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.t = [float(NOW)]
        self.jwt = SinhaJWT(KEY, issuer="api", audience="web", clock=lambda: self.t[0])

    def test_pair_and_verify(self):
        pair = self.jwt.issue_pair("u1", {"role": "admin"})
        c = self.jwt.verify(pair.access, token_use="access")
        self.assertEqual((c["sub"], c["role"], c["fam"]), ("u1", "admin", pair.family))
        with self.assertRaises(InvalidClaimError):
            self.jwt.verify(pair.refresh, token_use="access")

    def test_expiry_via_clock(self):
        pair = self.jwt.issue_pair("u1")
        self.t[0] += 16 * 60
        with self.assertRaises(ExpiredTokenError):
            self.jwt.verify(pair.access)
        self.jwt.verify(pair.refresh, token_use="refresh")   # 7d refresh still valid

    def test_refresh_rotation_and_reuse_detection(self):
        p1 = self.jwt.issue_pair("u1", {"role": "admin"})
        p2 = self.jwt.refresh(p1.refresh)
        self.assertEqual(self.jwt.verify(p2.access)["role"], "admin")
        self.assertEqual(p2.family, p1.family)
        with self.assertRaises(ReplayError):         # stolen/old refresh token
            self.jwt.refresh(p1.refresh)
        with self.assertRaises(RevokedTokenError):   # whole family now dead
            self.jwt.verify(p2.access)
        with self.assertRaises(RevokedTokenError):
            self.jwt.refresh(p2.refresh)

    def test_revoke_token_and_family(self):
        p = self.jwt.issue_pair("u1")
        self.jwt.revoke(p.access)
        with self.assertRaises(RevokedTokenError):
            self.jwt.verify(p.access)
        self.jwt.verify(p.refresh, token_use="refresh")
        self.jwt.revoke(p.refresh, family=True)
        with self.assertRaises(RevokedTokenError):
            self.jwt.verify(p.refresh, token_use="refresh")

    def test_one_time_token(self):
        tok = self.jwt.issue("u1", ttl="5m")
        self.jwt.verify(tok, once=True)
        with self.assertRaises(ReplayError):
            self.jwt.verify(tok, once=True)

    def test_wrong_audience_issuer(self):
        other = SinhaJWT(KEY, issuer="evil", audience="web", clock=lambda: self.t[0])
        with self.assertRaises(InvalidIssuerError):
            self.jwt.verify(other.issue("u"))

    def test_encrypted_and_nested_modes(self):
        for mode in ("encrypt", "nested"):
            j = SinhaJWT(KEY, mode=mode, issuer="api", clock=lambda: self.t[0], encryption_key=KEY2 if mode == "nested" else None)
            pair = j.issue_pair("u1", {"pii": "x"})
            self.assertEqual(j.verify(pair.access)["pii"], "x")
            self.assertEqual(j.refresh(pair.refresh).family, pair.family)
        with self.assertRaises(UnsupportedAlgorithmError):   # mode mismatch
            SinhaJWT(KEY, clock=lambda: self.t[0], issuer="api", audience="web").verify(
                encode({}, KEY, mode="encrypt", now=NOW), accept=("signed",))


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.t = [float(NOW)]
        self.jwt = SinhaJWT(KEY, issuer="api", audience="web", clock=lambda: self.t[0])

    def test_refresh_token_cannot_be_used_as_access(self):
        pair = self.jwt.issue_pair("u1")
        with self.assertRaises(InvalidClaimError):
            self.jwt.verify(pair.refresh)                       # default verify
        self.jwt.verify(pair.access)

    def test_family_revocation_outlives_the_reused_token(self):
        day = 86400
        p1 = self.jwt.issue_pair("u1")
        self.t[0] += 6 * day
        p2 = self.jwt.refresh(p1.refresh)                       # exp ~ day 13
        self.t[0] += day // 2
        with self.assertRaises(ReplayError):                    # theft detected on day 6.5
            self.jwt.refresh(p1.refresh)
        self.t[0] = NOW + 8 * day                               # p1 expired, p2 has not
        with self.assertRaises(RevokedTokenError):
            self.jwt.refresh(p2.refresh)

    def test_absolute_session_lifetime(self):
        pair = self.jwt.issue_pair("u1")
        for _ in range(5):                                      # rotate every 5 days
            self.t[0] += 5 * 86400
            pair = self.jwt.refresh(pair.refresh)
        self.t[0] += 6 * 86400                                  # day 31 > family_ttl 30d
        with self.assertRaises(ExpiredTokenError):
            self.jwt.refresh(pair.refresh)

    def test_crit_header_rejected(self):
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(sign({"exp": NOW + 9}, KEY, headers={"crit": ["x"], "x": 1}), KEY, now=NOW)

    def test_weak_keys_rejected(self):
        for raw in (b"\x00" * 32, b"A" * 32, b"ab" * 16, b"abc" * 12):
            with self.assertRaises(InvalidKeyError):
                SinhaKey.from_bytes(raw)

    def test_password_kdf_floor(self):
        with self.assertRaises(InvalidKeyError):
            SinhaKey.from_password("pw", b"s" * 16, logn=8)
        with self.assertRaises(InvalidKeyError):
            SinhaKey.from_password("pw", b"short")

    def test_context_derived_keys_are_isolated(self):
        a, b = KEY.derive("billing"), KEY.derive("search")
        tok = encode({}, a, now=NOW)
        decode(tok, a, now=NOW)
        for other in (b, KEY):
            with self.assertRaises(InvalidSignatureError):
                decode(tok, other, now=NOW)
        with self.assertRaises(InvalidKeyError):
            KEY.derive("")

    def test_bare_string_accept_and_algorithms(self):
        tok = encode({}, KEY, now=NOW)
        decode(tok, KEY, accept="signed", algorithms="SMAC144", now=NOW)
        with self.assertRaises(UnsupportedAlgorithmError):
            decode(tok, KEY, accept="encrypted", now=NOW)

    def test_unknown_kid_is_a_token_error(self):
        tok = encode({}, SinhaKey.generate("zzz"), now=NOW)
        with self.assertRaises(InvalidTokenError):
            decode(tok, KeyRing(SinhaKey.generate("a")), now=NOW)

    def test_bearer_extraction(self):
        self.assertEqual(extract_bearer("Bearer abc.def.ghi"), "abc.def.ghi")
        for bad in (None, "", "Bearer", "Bearer a b", "Basic abc", "Bearer  x", "bearer"):
            with self.assertRaises(DecodeError):
                extract_bearer(bad)

    def test_unserialisable_claims_raise_jwt_error(self):
        with self.assertRaises(JWTError):
            encode({"x": float("nan")}, KEY)
        with self.assertRaises(JWTError):
            encode({"x": object()}, KEY)

    def test_empty_payload_rejected(self):
        with self.assertRaises(ValueError):
            sign(b"", KEY)

    def test_decrypt_never_returns_unauthenticated_data(self):
        tok = encrypt(b"top secret payload", KEY, encoding="b64")
        h, n, c, t = tok.split(".")
        forged = ".".join((h, n, c, seg_encode(b"\x00" * 16, "b64")))
        with self.assertRaises(DecryptionError):
            decrypt(forged, KEY)


class RecodeTests(unittest.TestCase):
    def test_recode_preserves_validity_all_modes(self):
        for mode in MODES:
            for src, dst in (("sinhala", "b64"), ("b64", "sinhala")):
                tok = encode({"name": "ශ්‍රී ලංකා", "n": 1}, KEY, mode=mode, encoding=src, now=NOW)
                other = recode(tok, dst)
                self.assertNotEqual(tok, other)
                self.assertEqual(decode(other, KEY, now=NOW)["name"], "ශ්‍රී ලංකා")
                self.assertEqual(recode(other, src), tok)       # exact round-trip
        self.assertTrue(recode(encode({}, KEY), "b64").isascii())

    def test_recode_does_not_launder_forgeries(self):
        tok = encode({"r": "user"}, KEY, encoding="b64", now=NOW)
        h, p, t = tok.split(".")
        # Extract the string to avoid backslashes inside f-string (Python < 3.12 limitation)
        forged_payload = b'{"r":"root"}'
        encoded_forged = seg_encode(forged_payload, "b64")
        forged = recode(f"{h}.{encoded_forged}.{t}", "sinhala")
        with self.assertRaises(InvalidSignatureError):
            decode(forged, KEY, now=NOW, require_exp=False)
        with self.assertRaises(DecodeError):
            recode("not.a.token!", "sinhala")
        with self.assertRaises(ValueError):
            recode(tok, "latin1")

    def test_mac_is_over_decoded_bytes_with_length_prefix(self):
        # moving a byte between header and payload must invalidate the tag
        a = sign({"exp": NOW + 9}, KEY, encoding="b64")
        h, p, t = a.split(".")
        from sinha.jwt.codec import seg_decode as d
        hr, pr = d(h, "b64"), d(p, "b64")
        moved = ".".join((seg_encode(hr[:-1], "b64"), seg_encode(hr[-1:] + pr, "b64"), t))
        with self.assertRaises(JWTError):
            decode(moved, KEY, now=NOW)


class FuzzTests(unittest.TestCase):
    """Cheap randomised sanity checks (not a proof of security)."""

    def test_random_corruption_never_accepted(self):
        rnd = random.Random(99)
        for mode in MODES:
            for enc in ENCS:
                tok = encode({"u": "x" * 20}, KEY, mode=mode, encoding=enc, now=NOW)
                chars = sorted(set(tok) - {"."})
                for _ in range(150):
                    t = list(tok)
                    for _ in range(rnd.randint(1, 4)):
                        op = rnd.random()
                        i = rnd.randrange(len(t))
                        if op < 0.5 and t[i] != ".":
                            t[i] = rnd.choice(chars)
                        elif op < 0.75:
                            del t[i]
                        else:
                            t.insert(i, rnd.choice(chars))
                    bad = "".join(t)
                    if bad == tok:
                        continue
                    with self.assertRaises(JWTError):
                        decode(bad, KEY, now=NOW)

    def test_mac_avalanche(self):
        from sinha.jwt.tokens import _mac
        base = bytearray(b"x" * 64)
        ref = _mac(KEY, "SMAC144", b"{}", bytes(base))
        diffs = []
        for i in range(64):
            for bit in (0, 7):
                m = bytearray(base); m[i] ^= 1 << bit
                other = _mac(KEY, "SMAC144", b"{}", bytes(m))
                diffs.append(bin(int.from_bytes(ref, "big") ^ int.from_bytes(other, "big")).count("1"))
        mean = sum(diffs) / len(diffs)
        self.assertGreater(mean, 0.4 * 144); self.assertLess(mean, 0.6 * 144)
        self.assertGreater(min(diffs), 40)

    def test_tags_unique_per_key_and_message(self):
        from sinha.jwt.tokens import _mac
        tags = {_mac(k, "SMAC144", b"h", b"p%d" % i) for k in (KEY, KEY2) for i in range(100)}
        self.assertEqual(len(tags), 200)


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        import contextlib, io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_encode_decode_inspect(self):
        _, key, _ = self.run_cli("jwt", "keygen")
        key = key.strip()
        for extra in ([], ["--ascii"], ["--mode", "encrypt"], ["--mode", "nested", "--ascii"]):
            code, tok, _ = self.run_cli("jwt", "encode", "-k", key, "--claims", '{"r":"x"}', "--sub", "u", *extra)
            self.assertEqual(code, 0)
            code, out, _ = self.run_cli("jwt", "decode", "-k", key, tok.strip())
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["claims"]["r"], "x")
        code, out, _ = self.run_cli("jwt", "inspect", tok.strip())
        self.assertEqual(code, 0)

    def test_sign_verify_encrypt_decrypt_commands(self):
        import tempfile, os
        _, key, _ = self.run_cli("jwt", "keygen")
        with tempfile.TemporaryDirectory() as d:
            kf = os.path.join(d, "k")
            with open(kf, "w", encoding="utf-8") as fh:
                fh.write(key.strip() + "\n")
            os.chmod(kf, 0o600)
            _, tok, _ = self.run_cli("jwt", "sign", "--key-file", kf, "--claims", '{"a":1}', "--ascii")
            self.assertEqual(self.run_cli("jwt", "verify", "--key-file", kf, "-q", tok.strip())[0], 0)
            self.assertEqual(self.run_cli("jwt", "decrypt", "--key-file", kf, "-q", tok.strip())[0], 1)
            _, enc, _ = self.run_cli("jwt", "encrypt", "--key-file", kf, "--claims", '{"a":2}', "--ascii")
            self.assertEqual(self.run_cli("jwt", "decrypt", "--key-file", kf, "-q", enc.strip())[0], 0)
            self.assertEqual(self.run_cli("jwt", "verify", "--key-file", kf, "-q", enc.strip())[0], 1)
            code, out, _ = self.run_cli("jwt", "decode", "--key-file", kf, "--claims-only", enc.strip())
            self.assertEqual(json.loads(out)["a"], 2)
            code, out, _ = self.run_cli("jwt", "keyinfo", "--key-file", kf)
            self.assertEqual(code, 0); self.assertNotIn(key.strip(), out)

    def test_keygen_out_is_private_and_never_overwrites(self):
        import tempfile, os, stat
        with tempfile.TemporaryDirectory() as d:
            kf = os.path.join(d, "k")
            self.assertEqual(self.run_cli("jwt", "keygen", "--out", kf)[0], 0)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(kf).st_mode), 0o600)
            self.assertEqual(self.run_cli("jwt", "keygen", "--out", kf)[0], 1)  # exists

    def test_rekey_and_pair(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            self.run_cli("jwt", "keygen", "--out", a); self.run_cli("jwt", "keygen", "--out", b)
            for mode in ("sign", "encrypt", "nested"):
                _, tok, _ = self.run_cli("jwt", "encode", "--key-file", a, "--mode", mode, "--claims", '{"r":1}')
                code, new, _ = self.run_cli("jwt", "rekey", "--old-key-file", a, "--new-key-file", b, tok.strip())
                self.assertEqual(code, 0)
                self.assertEqual(self.run_cli("jwt", "decode", "--key-file", b, "-q", new.strip())[0], 0)
                self.assertEqual(self.run_cli("jwt", "decode", "--key-file", a, "-q", new.strip())[0], 1)
            code, out, _ = self.run_cli("jwt", "pair", "--key-file", a, "--sub", "u1", "--ascii")
            pair = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(self.run_cli("jwt", "decode", "--key-file", a, "-q", pair["access"])[0], 0)

    def test_recode_command(self):
        _, key, _ = self.run_cli("jwt", "keygen")
        _, tok, _ = self.run_cli("jwt", "encode", "-k", key.strip(), "--claims", '{"a":1}')
        code, asc, _ = self.run_cli("jwt", "recode", tok.strip())
        self.assertEqual(code, 0); self.assertTrue(asc.strip().isascii())
        self.assertEqual(self.run_cli("jwt", "decode", "-k", key.strip(), "-q", asc.strip())[0], 0)
        _, back, _ = self.run_cli("jwt", "recode", "--sinhala", asc.strip())
        self.assertEqual(back.strip(), tok.strip())

    def test_key_from_env_and_stdin(self):
        import os
        _, key, _ = self.run_cli("jwt", "keygen")
        os.environ["TEST_SINHA_KEY"] = key.strip()
        try:
            self.assertEqual(self.run_cli("jwt", "keyinfo", "--key-env", "TEST_SINHA_KEY")[0], 0)
            self.assertEqual(self.run_cli("jwt", "keyinfo", "--key-env", "NOPE_UNSET_VAR")[0], 1)
        finally:
            del os.environ["TEST_SINHA_KEY"]

    def test_output_escapes_terminal_attacks(self):
        _, key, _ = self.run_cli("jwt", "keygen")
        evil = {"name": "a\u202eb\x1b[31mred\u0085"}
        _, tok, _ = self.run_cli("jwt", "encode", "-k", key.strip(), "--claims", json.dumps(evil))
        _, out, _ = self.run_cli("jwt", "decode", "-k", key.strip(), tok.strip())
        for bad in ("\u202e", "\x1b", "\u0085"):
            self.assertNotIn(bad, out)
        self.assertIn("\\u202e", out)

    def test_invalid_exit_code(self):
        _, k1, _ = self.run_cli("jwt", "keygen"); _, k2, _ = self.run_cli("jwt", "keygen")
        _, tok, _ = self.run_cli("jwt", "encode", "-k", k1.strip())
        code, _, err = self.run_cli("jwt", "decode", "-k", k2.strip(), tok.strip())
        self.assertEqual(code, 1)
        self.assertIn("INVALID", err)


if __name__ == "__main__":
    unittest.main()
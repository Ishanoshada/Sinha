"""Example 01: Login & Authentication System using Sinha ROMix KDF and MAC tokens.

Demonstrates:
- Password strength gating with estimate_entropy() and crack_time()
- Salted memory-hard password hashing via derive_key() (ROMix)
- Constant-time login verification with hmac.compare_digest()
- Signed session token creation & verification with sinha_mac() / mac_verify()
"""

import hmac
import json
import os
import time

from sinha import (
    MIN_BITS,
    crack_time,
    derive_key,
    estimate_entropy,
    generate_key,
    generate_passphrase,
    mac_verify,
    sinha_mac,
)


class AuthService:
    """In-memory user authentication store backed by Sinha primitives."""

    def __init__(self, logn=10, passes=1):
        # Note: production offline storage should use logn >= 20 (MIN_LOGN).
        self.logn = logn
        self.passes = passes
        self.users = {}
        self.token_signing_key = generate_key()

    def register(self, username, password):
        bits = estimate_entropy(password)
        if bits < MIN_BITS:
            raise ValueError(
                f"Password too weak ({bits:.1f} bits < {MIN_BITS}); "
                f"offline crack ~ {crack_time(bits, 1e10)}"
            )
        salt = os.urandom(16)
        pw_hash = derive_key(password.encode("utf-8"), salt, self.logn, self.passes)
        self.users[username] = {"salt": salt, "hash": pw_hash}
        return bits

    def authenticate(self, username, password):
        record = self.users.get(username)
        if record is None:
            # Perform dummy derivation to keep response timing uniform.
            derive_key(password.encode("utf-8"), b"\x00" * 16, self.logn, self.passes)
            return None
        candidate = derive_key(
            password.encode("utf-8"), record["salt"], self.logn, self.passes
        )
        if not hmac.compare_digest(candidate, record["hash"]):
            return None
        payload = json.dumps({"sub": username, "iat": int(time.time())}, separators=(",", ":"))
        sig = sinha_mac(self.token_signing_key, payload)
        return f"{payload}|{sig}"

    def verify_session(self, token):
        if "|" not in token:
            return None
        payload, sig = token.rsplit("|", 1)
        if not mac_verify(self.token_signing_key, payload, sig):
            return None
        return json.loads(payload)


def main():
    auth = AuthService(logn=10, passes=1)

    # 1. Reject weak passwords automatically
    try:
        auth.register("alice", "password123")
    except ValueError as err:
        print("Rejected weak password:", err)

    # 2. Register with a generated pronounceable passphrase
    passphrase = generate_passphrase(128)
    bits = auth.register("alice", passphrase)
    print(f"Registered alice (~{bits:.1f} bits)")

    # 3. Successful login issues a MAC-signed session token
    token = auth.authenticate("alice", passphrase)
    assert token is not None
    claims = auth.verify_session(token)
    assert claims == {"sub": "alice", "iat": claims["iat"]}
    print("Verified session claims:", claims)

    # 4. Wrong password and tampered tokens are rejected
    assert auth.authenticate("alice", "wrong-passphrase") is None
    tampered = token.replace("alice", "admin")
    assert auth.verify_session(tampered) is None
    print("Wrong password and tampered session token rejected.")


if __name__ == "__main__":
    main()

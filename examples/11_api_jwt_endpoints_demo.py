"""Example 11: Sinhala-JWT REST API Demo against https://sinha.ishanoshada.com/.

Demonstrates calling the stateless JWT endpoints on the Sinha Web API:
  - POST /api/jwt/keygen   (generate a signing key)
  - POST /api/jwt/encode   (create an access or refresh token)
  - POST /api/jwt/decode   (verify a token and extract claims)
  - POST /api/jwt/inspect  (read header/claims without verification)

Note: The server API is stateless. It does not implement server-side
refresh-token rotation or reuse detection. Those features exist in the
local `SinhaJWT` class but are not exposed as REST endpoints.

Usage:
    python examples/11_api_jwt_endpoints_demo.py
    SINHA_API_BASE=http://127.0.0.1:5000 python examples/11_api_jwt_endpoints_demo.py
"""

import os
import requests

BASE_URL = os.environ.get("SINHA_API_BASE", "https://sinha.ishanoshada.com").rstrip("/")


def init_api_session(base_url=BASE_URL):
    sess = requests.Session()
    csrf = sess.get(f"{base_url}/api/csrf-token", timeout=20).json()["csrf_token"]
    return sess, {"X-CSRF-Token": csrf}


def main():
    sess, headers = init_api_session()

    # 1. Generate a JWT signing key
    keygen_res = sess.post(
        f"{BASE_URL}/api/jwt/keygen",
        json={"group": 11, "kid": "client-session-key"},
        headers=headers,
        timeout=20,
    )
    keygen_res.raise_for_status()
    key_data = keygen_res.json()
    jwt_key = key_data["key"]
    print(f"[1] Generated JWT Signing Key: {jwt_key[:30]}... (kid={key_data.get('kid')})")

    # 2. Issue an Access Token (signed, expires in 15m)
    access_res = sess.post(
        f"{BASE_URL}/api/jwt/encode",
        json={
            "key": jwt_key,
            "mode": "sign",
            "claims": {"role": "customer", "kyc_verified": True},
            "subject": "user-123",
            "issuer": "sinha-api-server",
            "audience": "sinha-web-client",
            "expires_in": "15m",
            "encoding": "b64",
        },
        headers=headers,
        timeout=20,
    )
    access_res.raise_for_status()
    access_token = access_res.json()["token"]
    print(f"[2] Issued Access Token:  {access_token[:30]}...")

    # 3. Issue a Refresh Token (signed, expires in 7d, different jti)
    refresh_res = sess.post(
        f"{BASE_URL}/api/jwt/encode",
        json={
            "key": jwt_key,
            "mode": "sign",
            "claims": {"role": "customer", "kyc_verified": True, "token_use": "refresh"},
            "subject": "user-123",
            "issuer": "sinha-api-server",
            "audience": "sinha-web-client",
            "expires_in": "7d",
            "encoding": "b64",
        },
        headers=headers,
        timeout=20,
    )
    refresh_res.raise_for_status()
    refresh_token = refresh_res.json()["token"]
    print(f"[3] Issued Refresh Token: {refresh_token[:30]}...")

    # 4. Verify the Access Token
    decode_res = sess.post(
        f"{BASE_URL}/api/jwt/decode",
        json={
            "key": jwt_key,
            "token": access_token,
            "issuer": "sinha-api-server",
            "audience": "sinha-web-client",
            "require_exp": True,
        },
        headers=headers,
        timeout=20,
    )
    decode_res.raise_for_status()
    decoded = decode_res.json()
    if decoded.get("valid"):
        print(f"[4] Access Token Verified. Subject: {decoded['claims']['sub']} (Role: {decoded['claims']['role']})")
    else:
        print(f"[4] Verification failed: {decoded.get('error')}")

    # 5. Client-side refresh simulation: issue a new Access Token using the same claims
    #    (The server is stateless; rotation logic belongs on the client/backend.)
    new_access_res = sess.post(
        f"{BASE_URL}/api/jwt/encode",
        json={
            "key": jwt_key,
            "mode": "sign",
            "claims": {"role": "customer", "kyc_verified": True},
            "subject": "user-123",
            "issuer": "sinha-api-server",
            "audience": "sinha-web-client",
            "expires_in": "15m",
            "encoding": "b64",
        },
        headers=headers,
        timeout=20,
    )
    new_access_res.raise_for_status()
    new_access = new_access_res.json()["token"]
    print(f"[5] Refreshed Access Token: {new_access[:30]}...")

    # 6. Test tamper detection: flip one character in the signature segment
    tampered = access_token[:-5] + "AAAAA"
    tamper_res = sess.post(
        f"{BASE_URL}/api/jwt/decode",
        json={
            "key": jwt_key,
            "token": tampered,
            "issuer": "sinha-api-server",
            "audience": "sinha-web-client",
        },
        headers=headers,
        timeout=20,
    )
    
    # The API returns 400 Bad Request for tampered tokens (invalid signature)
    if tamper_res.status_code in (400, 401) or tamper_res.json().get("valid") is False:
        print("[6] 🛡️ Tampered token correctly rejected by server.")
    else:
        print(f"[6] Unexpected response for tampered token: {tamper_res.status_code}")

    # 7. Inspect a token without verification (useful for debugging)
    inspect_res = sess.post(
        f"{BASE_URL}/api/jwt/inspect",
        json={"token": access_token},
        headers=headers,
        timeout=20,
    )
    inspect_res.raise_for_status()
    inspected = inspect_res.json()
    print(f"[7] Inspected token (unverified): kind={inspected.get('kind')}, "
          f"claims={inspected.get('claims')}")


if __name__ == "__main__":
    main()
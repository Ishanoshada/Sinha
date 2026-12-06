"""Example 10: Sinhala-JWT Authentication & RBAC Workflow (Local Library Usage).

Demonstrates how to build a complete authentication and authorization system
using `sinha.jwt` with Role-Based Access Control (RBAC):
1. Setup a JWT Issuer.
2. Issue tokens for different user roles (user, admin, superadmin).
3. Verify tokens and enforce role-based access to simulated API routes.
4. Rotate tokens using the Refresh token (`refresh`).
5. Detect Refresh Token Reuse (Replay Attack) and automatically revoke the family.

Usage:
    python examples/10_jwt_authentication_workflow.py
"""

from sinha.jwt import SinhaKey, SinhaJWT
from sinha.jwt.errors import ReplayError, RevokedTokenError, JWTError

# Role hierarchy: higher number = more permissions
ROLE_HIERARCHY = {"user": 1, "admin": 2, "superadmin": 3}


def check_access(auth: SinhaJWT, token: str, required_role: str) -> tuple[bool, str]:
    """Simulates a Flask/FastAPI dependency to protect a route."""
    try:
        claims = auth.verify(token, token_use="access")
        user_role = claims.get("role", "user")
        
        if ROLE_HIERARCHY.get(user_role, 0) >= ROLE_HIERARCHY[required_role]:
            return True, f"Access Granted (Role: {user_role})"
        else:
            return False, f"403 Forbidden (Requires {required_role}, you are {user_role})"
    except JWTError as e:
        return False, f"401 Unauthorized ({type(e).__name__})"


def main():
    # 1. Setup the JWT Issuer (e.g., your API server)
    master_key = SinhaKey.generate(kid="2026-auth-key")
    auth = SinhaJWT(
        key=master_key,
        issuer="sinha-api-server",
        audience="sinha-web-client",
        access_ttl="15m",
        refresh_ttl="7d"
    )
    print("✅ Initialized SinhaJWT Issuer with RBAC.\n")

    # 2. User Logins -> Issue Access & Refresh pairs
    users = {
        "alice": {"role": "user", "tenant_id": "acme"},
        "bob": {"role": "admin", "tenant_id": "acme"},
        "charlie": {"role": "superadmin", "tenant_id": "global"}
    }
    
    tokens = {}
    for username, claims in users.items():
        pair = auth.issue_pair(subject=username, claims=claims)
        tokens[username] = pair
        print(f"[*] Logged in {username:7s} (Role: {claims['role']:10s}) | Token: {pair.access[:20]}...")

    print("\n--- 🛡️ Testing RBAC Route Protections ---")
    
    # Alice (user) tries to access admin route
    ok, msg = check_access(auth, tokens["alice"].access, required_role="admin")
    print(f"[Alice  -> /admin/dashboard] {ok}: {msg}")

    # Bob (admin) tries to access admin route
    ok, msg = check_access(auth, tokens["bob"].access, required_role="admin")
    print(f"[Bob    -> /admin/dashboard] {ok}: {msg}")

    # Charlie (superadmin) tries to access system config
    ok, msg = check_access(auth, tokens["charlie"].access, required_role="superadmin")
    print(f"[Charlie-> /system/config  ] {ok}: {msg}")

    print("\n--- 🔄 Testing Token Rotation ---")
    # Alice refreshes her token
    new_alice_pair = auth.refresh(tokens["alice"].refresh)
    print(f"[*] Alice's token refreshed. New Family ID: {new_alice_pair.family}")

    print("\n--- 🚨 Testing Replay Attack Detection ---")
    # An attacker steals Alice's OLD refresh token and tries to use it
    try:
        print("[*] Attacker attempts to use Alice's OLD refresh token...")
        auth.refresh(tokens["alice"].refresh)
    except ReplayError:
        print("🛡️ [BLOCKED] Replay Attack detected! The entire token family is now revoked.")

    print("\n--- 🚫 Testing Revoked Token Access ---")
    # Because the family was revoked, Alice's NEW access token should now fail
    ok, msg = check_access(auth, new_alice_pair.access, required_role="user")
    print(f"[Alice  -> /profile        ] {ok}: {msg}")


if __name__ == "__main__":
    main()
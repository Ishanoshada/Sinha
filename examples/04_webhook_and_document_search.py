"""Example 04: Signed Webhooks & Fast Document Search/Sharding with SinhaRoll.

Demonstrates:
- Signing outgoing JSON webhook payloads with sinha_mac()
- Verifying webhook authenticity + replay window with mac_verify()
- Consistent shard/partition routing using SinhaRoll.bucket()
- Fast Rabin-Karp multi-occurrence search using SinhaRoll.find_all()
"""

import json
import time

from sinha import SinhaRoll, generate_key, mac_verify, sinha_mac


def sign_webhook(secret, event_dict, timestamp=None):
    ts = int(time.time()) if timestamp is None else timestamp
    body = json.dumps(event_dict, sort_keys=True, separators=(",", ":"))
    signed_msg = f"{ts}.{body}"
    tag = sinha_mac(secret, signed_msg)
    return {"timestamp": ts, "tag": tag, "body": body}


def verify_webhook(secret, headers_and_body, max_age_sec=300):
    now = int(time.time())
    ts = headers_and_body["timestamp"]
    if abs(now - ts) > max_age_sec:
        return False, "expired timestamp"
    signed_msg = f"{ts}.{headers_and_body['body']}"
    if not mac_verify(secret, signed_msg, headers_and_body["tag"]):
        return False, "invalid MAC"
    return True, json.loads(headers_and_body["body"])


def main():
    webhook_secret = generate_key()
    payload = {"event": "invoice.paid", "invoice_id": "INV-9001", "amount": 4500}
    signed = sign_webhook(webhook_secret, payload)

    ok, parsed = verify_webhook(webhook_secret, signed)
    assert ok and parsed == payload
    print("Webhook verified:", parsed)

    # Tampered body fails constant-time MAC check
    tampered = dict(signed, body=signed["body"].replace("4500", "1"))
    ok_bad, reason = verify_webhook(webhook_secret, tampered)
    assert not ok_bad
    print("Tampered webhook rejected:", reason)

    # Consistent partitioning & Rabin-Karp text search with SinhaRoll
    roller = SinhaRoll(seed="cluster-shard-v1")
    for tenant in ("tenant-colombo", "tenant-kandy", "tenant-galle"):
        shard = roller.bucket(tenant, 16)
        assert 0 <= shard < 16
        print(f"Tenant {tenant:15s} -> shard {shard:2d} (hash={roller.hash(tenant)})")

    corpus = "ශ්‍රී ලංකාව පිහිටි ශ්‍රී ලංකා දූපත - ශ්‍රී ලංකා"
    needle = "ශ්‍රී ලංකා"
    hits = roller.find_all(corpus, needle)
    assert len(hits) == 3 and all(corpus[i:i + len(needle)] == needle for i in hits)
    print("Pattern occurrences at code-point indices:", hits)


if __name__ == "__main__":
    main()

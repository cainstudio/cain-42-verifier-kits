#!/usr/bin/env python3
"""Verify an external reviewer attestation (Ed25519 over canonical JSON, no CAIN imports).

Usage: python3 -I verify_attestation.py <attestation.json> <reviewer-pubkey-hex>
"""
import json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def main(path, key):
    a = json.loads(open(path).read())
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key))
    pub.verify(bytes.fromhex(a["signature"]), canon({k: v for k, v in a.items() if k != "signature"}))
    if a.get("schema") != "cain42.external-review.v1": raise SystemExit("ATTESTATION FAIL: schema")
    print("ATTESTATION OK:", a["bundle"]["name"], a["verdict"], a["reviewer"]["key_fingerprint"])
if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

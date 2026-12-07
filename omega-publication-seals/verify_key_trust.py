#!/usr/bin/env python3
"""Pinned-key trust checks for CAIN-42 OMEGA seals (stdlib + `cryptography` only).

This module implements the trust rules the reviewer kit needs:

* a key is identified by `fingerprint_sha256 = SHA256(raw 32-byte Ed25519 key)`;
* the first 16 hex chars are the public `key_id` used inside seal records;
* an unknown key, a revoked key, a key outside its validity window, or a key whose
  recorded fingerprint does not recompute is rejected;
* a trust file that lives *inside* the bundle being checked is refused, so a bundle
  cannot establish its own signing authority.

It does not decide whether a scientific claim is true.  A valid signature is
authenticity of a record, not correctness of a result.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone

SCHEMA = "cain42.omega_seal.v1"
NAME = "OMEGA SEAL"
DOMAIN = "cain42.omega-seal.v1"
FMT = "%Y-%m-%dT%H:%M:%SZ"

PASS, FAIL, BLOCKED = "PASS", "FAIL", "BLOCKED"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def fingerprint(public_key_b64: str) -> str:
    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
    return hashlib.sha256(raw).hexdigest()


def load_json(path_or_url: str):
    if re.match(r"^https://", path_or_url):
        with urllib.request.urlopen(
            urllib.request.Request(path_or_url, headers={"User-Agent": "cain42-reviewer/1"}), timeout=20
        ) as r:
            return json.load(r)
    with open(path_or_url, encoding="utf-8") as f:
        return json.load(f)


def load_trust(path: str):
    data = load_json(path)
    if data.get("schema") != "cain42.key_trust.v1":
        raise ValueError("not a cain42.key_trust.v1 file")
    return data


def validate_trust(trust: dict, now: datetime | None = None) -> list[dict]:
    """Recompute every fingerprint and reject unknown/revoked/expired keys."""
    now = now or datetime.now(timezone.utc)
    revoked = set(trust.get("revoked", []))
    issues = []
    for key_id, k in (trust.get("keys") or {}).items():
        try:
            fp = fingerprint(k["public_key_b64"])
        except Exception as exc:
            issues.append({"key_id": key_id, "issue": f"undecodable key: {exc}", "severity": "FAIL"})
            continue
        if fp[:16] != key_id:
            issues.append({"key_id": key_id, "issue": f"key_id does not match fingerprint {fp[:16]}", "severity": "FAIL"})
        if k.get("fingerprint_sha256") and k["fingerprint_sha256"] != fp:
            issues.append({"key_id": key_id, "issue": "recorded fingerprint does not recompute", "severity": "FAIL"})
        if k.get("algorithm") != "Ed25519":
            issues.append({"key_id": key_id, "issue": f"unsupported algorithm {k.get('algorithm')}", "severity": "FAIL"})
        if key_id in revoked or k.get("status") == "revoked":
            issues.append({"key_id": key_id, "issue": "key is revoked", "severity": "FAIL"})
        elif k.get("status") != "active":
            issues.append({"key_id": key_id, "issue": f"key status is {k.get('status')}", "severity": "FAIL"})
        for field in ("valid_from", "valid_until"):
            value = k.get(field)
            if value:
                try:
                    when = datetime.strptime(value, FMT).replace(tzinfo=timezone.utc)
                except ValueError:
                    issues.append({"key_id": key_id, "issue": f"bad {field}", "severity": "FAIL"})
                    continue
                if field == "valid_from" and now < when:
                    issues.append({"key_id": key_id, "issue": "key not yet valid", "severity": "FAIL"})
                if field == "valid_until" and now > when:
                    issues.append({"key_id": key_id, "issue": "key expired", "severity": "FAIL"})
    return issues


def seal_message(seal: dict) -> bytes:
    body = {k: v for k, v in seal.items() if k != "signature_b64"}
    return f"{DOMAIN}\x1f{hashlib.sha256(canonical(body)).hexdigest()}".encode("utf-8")


def verify_seal(seal: dict, trust: dict, now: datetime | None = None, check_window: bool = True) -> tuple[str, str]:
    """Return (PASS|FAIL, detail).  Rejects malformed records, unknown/revoked keys, bad signatures."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    required = ("schema", "name", "seal_id", "decision_id", "verdict", "authorizes", "record_digest",
                "issued_at", "expires_at", "single_use", "key_id", "signature_b64")
    if not isinstance(seal, dict) or any(k not in seal for k in required):
        return FAIL, "malformed seal: missing required fields"
    if seal["schema"] != SCHEMA or seal["name"] != NAME or seal["single_use"] is not True:
        return FAIL, "malformed seal: wrong schema/name/single_use"
    if seal["authorizes"] is True and seal["verdict"] != "ALLOWED":
        return FAIL, "authorizing seal with a non-ALLOWED verdict"
    key = (trust.get("keys") or {}).get(seal["key_id"])
    if not key:
        return FAIL, f"unknown key_id {seal['key_id']}"
    revoked = set(trust.get("revoked", []))
    if seal["key_id"] in revoked or key.get("status") != "active":
        return FAIL, f"key_id {seal['key_id']} is revoked or not active"
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(key["public_key_b64"]))
        pub.verify(base64.b64decode(seal["signature_b64"]), seal_message(seal))
    except (InvalidSignature, ValueError, TypeError) as exc:
        return FAIL, f"signature does not verify: {exc}"
    now = now or datetime.now(timezone.utc)
    if check_window:
        issued = datetime.strptime(seal["issued_at"], FMT).replace(tzinfo=timezone.utc)
        expires = datetime.strptime(seal["expires_at"], FMT).replace(tzinfo=timezone.utc)
        if now < issued:
            return FAIL, f"seal not yet valid: {seal['issued_at']}"
        if seal["authorizes"] is True and now >= expires:
            # Authentic historical YES, no longer redeemable.  Still a valid record.
            return PASS, f"authentic YES, window ended {seal['expires_at']} (not redeemable)"
    if seal["authorizes"] is not True:
        return PASS, f"authentic receipt of verdict {seal['verdict']}; does NOT authorize action"
    return PASS, "authentic authorizing seal inside its window"


def compare_issuer(trust: dict, issuer_url: str) -> dict:
    """Consistency check against the issuer endpoint.  This is NOT independent trust."""
    try:
        data = load_json(issuer_url)
    except Exception as exc:
        return {"status": BLOCKED, "url": issuer_url, "detail": f"unreachable: {exc}"}
    issuer_keys = data.get("keys", data)
    ours = {k: v["public_key_b64"] for k, v in (trust.get("keys") or {}).items() if v.get("role") == "omega_seal_decision"}
    matches = {k: (issuer_keys.get(k) == v) for k, v in ours.items()}
    missing_in_issuer = [k for k in ours if k not in issuer_keys]
    extra_in_issuer = [k for k in issuer_keys if k not in ours]
    ok = all(matches.values()) and not missing_in_issuer
    return {"status": PASS if ok else FAIL, "url": issuer_url, "matches": matches,
            "missing_in_issuer": missing_in_issuer, "extra_in_issuer": extra_in_issuer,
            "note": "consistency with the issuer endpoint does not create independent trust"}


def _main(argv):
    import argparse
    p = argparse.ArgumentParser(description="Verify CAIN-42 key trust and OMEGA seals")
    p.add_argument("--trust", required=True)
    p.add_argument("--seal")
    p.add_argument("--issuer-url")
    p.add_argument("--bundle-dir", help="refuse if --trust is inside this directory")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    trust = load_trust(a.trust)
    if a.bundle_dir:
        import os
        trust_abs = os.path.abspath(a.trust)
        bundle_abs = os.path.abspath(a.bundle_dir)
        if trust_abs.startswith(bundle_abs + os.sep):
            print("FAIL trust file is inside the bundle under test", file=sys.stderr)
            return 1
    out = {"trust_file": a.trust, "trust_issues": validate_trust(trust)}
    rc = 0 if not out["trust_issues"] else 1
    if a.issuer_url:
        out["issuer_comparison"] = compare_issuer(trust, a.issuer_url)
        if out["issuer_comparison"]["status"] != PASS:
            rc = max(rc, 2)
    if a.seal:
        seal = load_json(a.seal)
        seal = seal.get("omega_seal", seal)
        status, detail = verify_seal(seal, trust)
        out["seal"] = {"path": a.seal, "status": status, "detail": detail,
                       "seal_label": seal.get("seal_label"), "key_id": seal.get("key_id")}
        if status != PASS:
            rc = 1
    out["status"] = PASS if rc == 0 else (BLOCKED if rc == 2 else FAIL)
    print(json.dumps(out, indent=1) if a.json else json.dumps(out, indent=1))
    return rc


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))

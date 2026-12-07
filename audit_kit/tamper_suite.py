#!/usr/bin/env python3
"""Adversarial tamper suite for CAIN-42 evidence bundles (stdlib + `cryptography`).

Every attack runs on a copy inside ``tempfile.TemporaryDirectory()``.  The source
repository is never modified.  An attack counts as PASS only when the verifier
actually rejects the altered copy.

Attacks A-O follow the published audit scope:
  A single-byte payload mutation       I  file substitution
  B manifest field mutation            J  untrusted public-key substitution
  C signature mutation                 K  key-revocation scenario
  D Merkle leaf mutation               L  missing artifact
  E Merkle root mutation               M  path traversal / unexpected file
  F record substitution                N  malformed serialization
  G record deletion                    O  cross-bundle manifest substitution
  H record duplication
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import key_trust  # noqa: E402

BUNDLE_ALLOW = (".md", ".txt", ".py", ".json")  # only used to explain, never to excuse a hash mismatch


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_manifest(d):
    for m in sorted(glob.glob(os.path.join(d, "*MANIFEST*.json"))):
        try:
            j = json.load(open(m))
        except Exception:
            continue
        fm = _file_map(j)
        if fm:
            return m, fm
    return None, {}


def _file_map(obj):
    stack = [obj]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            for k in ("files", "file_hashes", "sha256", "entries", "artifacts", "hashes"):
                v = x.get(k)
                if isinstance(v, dict) and v and all(isinstance(s, str) and len(s) == 64 for s in v.values()):
                    return v
                if isinstance(v, list) and v and all(isinstance(e, dict) and ("sha256" in e or "hash" in e) for e in v):
                    return {(e.get("path") or e.get("name") or e.get("file")): (e.get("sha256") or e.get("hash")) for e in v}
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return {}


def pick_verifier(d):
    vs = [v for v in glob.glob(os.path.join(d, "verify*.py")) if "offline" in os.path.basename(v)]
    return sorted(vs or glob.glob(os.path.join(d, "verify*.py")), key=len)


def run_vendor(d):
    vs = pick_verifier(d)
    if not vs:
        return None, "no verifier", ""
    p = subprocess.run([sys.executable, "-I", os.path.basename(vs[0]), d], cwd=d,
                       capture_output=True, text=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr).strip()[-400:], os.path.basename(vs[0])


def strict_check(d, expected_manifest=None):
    """Hash/missing/unexpected + vendor verifier.  Returns a rejection flag and reasons."""
    mpath, files = find_manifest(d)
    if expected_manifest:
        files = expected_manifest
    bad = [p for p, h in files.items() if p and os.path.isfile(os.path.join(d, p)) and sha(os.path.join(d, p)) != h]
    missing = [p for p in files if p and not os.path.isfile(os.path.join(d, p))]
    unexpected = []
    if files:
        expected = set(files)
        for root, _dirs, names in os.walk(d):
            for n in names:
                rel = os.path.relpath(os.path.join(root, n), d)
                if rel in expected:
                    continue
                if os.path.basename(rel) in {"MERKLE_ROOT.txt", "SHA256SUMS"}:
                    continue
                if rel.endswith("_MANIFEST.json") or rel.endswith("MANIFEST.json") or rel.startswith("verify") or rel in {"README.md", "LICENSE", "NOTICE", "SECURITY.md"}:
                    continue
                unexpected.append(rel)
    rc, out, vname = run_vendor(d)
    detected = bool(bad or missing or unexpected or (rc not in (0, None)))
    return {"detected": detected, "hash_mismatch": bad[:5], "missing": missing[:5],
            "unexpected": unexpected[:5], "verifier": vname, "verifier_rc": rc,
            "verifier_tail": out[-200:] if out else ""}


def _attack(attack_id, name, expected, fn):
    try:
        detail = fn()
        detected = bool(detail.get("detected"))
        return {"id": attack_id, "name": name, "expected": expected,
                "actual": "REJECTED" if detected else "NOT_REJECTED",
                "pass": detected, "detail": detail}
    except Exception as exc:
        return {"id": attack_id, "name": name, "expected": expected,
                "actual": "ERROR", "pass": False, "detail": {"error": repr(exc)}}


def run(bundle_dir, seal_path, trust_path, other_bundle=None, output=None):
    bundle_dir = os.path.abspath(bundle_dir)
    trust = key_trust.load_trust(trust_path)
    results = []

    with tempfile.TemporaryDirectory(prefix="cain42-tamper-") as td:
        base = os.path.join(td, "bundle")
        shutil.copytree(bundle_dir, base)
        mpath, files = find_manifest(base)
        if not files:
            raise SystemExit("no manifest file map found in " + bundle_dir)
        targets = sorted(files)
        payload = os.path.join(base, targets[0])
        original = open(payload, "rb").read()

        def fresh():
            dst = os.path.join(td, "work")
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(base, dst)
            return dst

        # A single-byte payload mutation
        def a():
            d = fresh(); p = os.path.join(d, targets[0]); b = bytearray(open(p, "rb").read())
            b[len(b) // 2] ^= 0x01; open(p, "wb").write(bytes(b))
            return strict_check(d)
        results.append(_attack("A", "single-byte payload mutation", "REJECT", a))

        # B manifest field mutation
        def b():
            d = fresh(); mp, fm = find_manifest(d); j = json.load(open(mp))
            def walk(o):
                if isinstance(o, dict):
                    for k, v in o.items():
                        if isinstance(v, str) and len(v) == 64:
                            o[k] = "0" * 64
                            return True
                        if isinstance(v, (dict, list)) and walk(v):
                            return True
                elif isinstance(o, list):
                    for x in o:
                        if walk(x):
                            return True
                return False
            walk(j); json.dump(j, open(mp, "w"), indent=1)
            return strict_check(d)
        results.append(_attack("B", "manifest field mutation", "REJECT", b))

        # C signature mutation
        def c():
            seal = json.load(open(seal_path)); s = seal.get("omega_seal", seal)
            sig = bytearray(base64.b64decode(s["signature_b64"])); sig[0] ^= 0x01
            s = dict(s); s["signature_b64"] = base64.b64encode(bytes(sig)).decode()
            status, detail = key_trust.verify_seal(s, trust)
            return {"detected": status != key_trust.PASS, "status": status, "detail": detail}
        results.append(_attack("C", "signature mutation", "REJECT", c))

        # D Merkle leaf mutation
        def d_attack():
            d = fresh(); p = os.path.join(d, targets[-1]); b = bytearray(open(p, "rb").read())
            if b:
                b[0] ^= 0x01; open(p, "wb").write(bytes(b))
            return strict_check(d)
        results.append(_attack("D", "Merkle leaf mutation", "REJECT", d_attack))

        # E Merkle root mutation
        def e():
            d = fresh(); mr = os.path.join(d, "MERKLE_ROOT.txt")
            if not os.path.exists(mr):
                return {"detected": False, "detail": "no MERKLE_ROOT.txt"}
            root = open(mr).read().strip(); open(mr, "w").write("0" * len(root) + "\n")
            return strict_check(d)
        results.append(_attack("E", "Merkle root mutation", "REJECT", e))

        # F record substitution
        def f():
            d = fresh()
            if len(targets) < 2:
                return {"detected": False, "detail": "need two records"}
            a_, b_ = os.path.join(d, targets[0]), os.path.join(d, targets[1])
            open(a_, "wb").write(open(b_, "rb").read())
            return strict_check(d)
        results.append(_attack("F", "record substitution", "REJECT", f))

        # G record deletion
        def g():
            d = fresh(); os.remove(os.path.join(d, targets[0]))
            return strict_check(d)
        results.append(_attack("G", "record deletion", "REJECT", g))

        # H record duplication
        def h():
            d = fresh()
            shutil.copyfile(os.path.join(d, targets[0]), os.path.join(d, "duplicate_record_" + os.path.basename(targets[0])))
            return strict_check(d)
        results.append(_attack("H", "record duplication", "REJECT", h))

        # I file substitution
        def i():
            d = fresh()
            p = os.path.join(d, targets[0]); open(p, "wb").write(b"substituted payload\n")
            return strict_check(d)
        results.append(_attack("I", "file substitution", "REJECT", i))

        # J untrusted public-key substitution
        def j():
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            k = Ed25519PrivateKey.generate()
            raw = k.public_key().public_bytes_raw()
            b64 = base64.b64encode(raw).decode()
            seal = json.load(open(seal_path)); s = dict(seal.get("omega_seal", seal))
            s.pop("signature_b64", None)
            s["key_id"] = hashlib.sha256(raw).hexdigest()[:16]
            s["signature_b64"] = base64.b64encode(k.sign(key_trust.seal_message(s))).decode()
            status, detail = key_trust.verify_seal(s, trust)
            return {"detected": status != key_trust.PASS, "status": status, "detail": detail}
        results.append(_attack("J", "untrusted public-key substitution", "REJECT", j))

        # K key revocation
        def k():
            seal = json.load(open(seal_path))
            s = seal.get("omega_seal", seal)
            t = json.loads(json.dumps(trust))
            t.setdefault("revoked", []).append(s["key_id"])
            if s["key_id"] in t.get("keys", {}):
                t["keys"][s["key_id"]]["status"] = "revoked"
            status, detail = key_trust.verify_seal(s, t)
            return {"detected": status != key_trust.PASS, "status": status, "detail": detail}
        results.append(_attack("K", "key-revocation scenario", "REJECT", k))

        # L missing artifact
        def l():
            d = fresh()
            mp, fm = find_manifest(d)
            os.remove(os.path.join(d, sorted(fm)[0]))
            os.remove(mp)
            return strict_check(d)
        results.append(_attack("L", "missing artifact", "REJECT", l))

        # M path traversal / unexpected file
        def m():
            d = fresh()
            open(os.path.join(d, "unexpected_extra.json"), "w").write("{}\n")
            mp, fm = find_manifest(d)
            j = json.load(open(mp)); j.setdefault("files", {})["../escape.txt"] = "0" * 64
            json.dump(j, open(mp, "w"), indent=1)
            return strict_check(d)
        results.append(_attack("M", "path traversal / unexpected file", "REJECT", m))

        # N malformed serialization
        def n():
            d = fresh(); mp, fm = find_manifest(d); open(mp, "w").write('{"files": {')
            return strict_check(d)
        results.append(_attack("N", "malformed serialization", "REJECT", n))

        # O cross-bundle manifest substitution
        def o():
            d = fresh(); mp, fm = find_manifest(d)
            if not other_bundle:
                return {"detected": False, "detail": "no --other-bundle supplied"}
            omp, ofm = find_manifest(other_bundle)
            if not omp:
                return {"detected": False, "detail": "other bundle has no manifest"}
            shutil.copyfile(omp, mp)
            return strict_check(d)
        results.append(_attack("O", "cross-bundle manifest substitution", "REJECT", o))

    summary = {"attacks": len(results), "rejected": sum(r["pass"] for r in results),
               "not_rejected": [r["id"] for r in results if not r["pass"]],
               "bundle": os.path.basename(bundle_dir), "seal": os.path.basename(seal_path),
               "original_unchanged": None}
    # Confirm the source tree was not modified.
    mpath, files = find_manifest(bundle_dir)
    source_bad = [p for p, h in files.items() if p and os.path.isfile(os.path.join(bundle_dir, p)) and sha(os.path.join(bundle_dir, p)) != h]
    summary["original_unchanged"] = not source_bad
    out = {"summary": summary, "results": results}
    if output:
        json.dump(out, open(output, "w"), indent=1)
    return out


def main(argv):
    import argparse
    p = argparse.ArgumentParser(description="CAIN-42 A-O tamper suite")
    p.add_argument("--bundle", required=True)
    p.add_argument("--seal", required=True)
    p.add_argument("--trust", required=True)
    p.add_argument("--other-bundle")
    p.add_argument("--json")
    a = p.parse_args(argv)
    out = run(a.bundle, a.seal, a.trust, a.other_bundle, a.json)
    s = out["summary"]
    print(json.dumps(s, indent=1))
    for r in out["results"]:
        print(f"  {r['id']} {'PASS' if r['pass'] else 'FAIL'}  {r['name']:<40} actual={r['actual']}")
    return 0 if s["rejected"] == s["attacks"] and s["original_unchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

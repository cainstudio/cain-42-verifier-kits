#!/usr/bin/env python3
"""RSI-KIT-3 — re-verify the four newest CSP/PPS bundles from clean copies.

Imports only the standard library plus `cryptography` (for the kit manifest).
For each of the four included bundles this checks the seal record, the Merkle root,
and re-runs the bundle's own verifier with `python3 -I` from a clean copy.

Record-level reproduction by the same team, not an external review.

  python3 verify_rsi_kit3.py <kit dir>
"""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i+1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")

def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    seals = json.loads((root / "SEALS.json").read_text())["records"]
    man = json.loads((root / "MANIFEST.json").read_text())
    checks, fail = [], []
    def check(n, ok, d=""):
        checks.append({"check": n, "ok": bool(ok), "detail": str(d)[:200]})
        if not ok: fail.append(n)
    # manifest signature and file set
    mb = {k: man[k] for k in ("schema","study","status","name","created_at","verifier","pubkey_ed25519","files","merkle_root","engine_withheld","external_review","model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(bytes.fromhex(man["signature"]), canon(mb)); check("manifest signature", True)
    except Exception: check("manifest signature", False)
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.name not in ("MANIFEST.json","MERKLE_ROOT.txt","VERIFICATION_RESULTS.json","TAMPER_RESULTS.json"))
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    # each bundle
    for rec in seals:
        d = root / "bundles" / rec["bundle"]
        check(f"{rec['id']} present", d.is_dir())
        local = (d / "MERKLE_ROOT.txt").read_text().strip() if (d / "MERKLE_ROOT.txt").exists() else None
        check(f"{rec['id']} seal ALLOWED", rec["seal_verdict"] == "ALLOWED")
        check(f"{rec['id']} root matches", rec["seal_root"] == local, [rec["seal_root"], local])
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "b"; shutil.copytree(d, dst)
            p = subprocess.run([sys.executable, "-I", str(dst / rec["verifier"]), str(dst)], capture_output=True, text=True)
            ok = p.returncode == 0
            try: body = json.loads(p.stdout); ok = ok and not body.get("failed")
            except Exception: ok = False
            check(f"{rec['id']} verifier exit 0", ok, p.returncode)
    print(json.dumps({"checks": len(checks), "passed": sum(c["ok"] for c in checks), "failed": fail}, indent=1))
    return 0 if not fail else 1

if __name__ == "__main__":
    raise SystemExit(main())

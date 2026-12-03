# CAIN-42 external reviewer guide

You are the independent reviewer. You do not need CAIN code; the kit uses only the Python standard library and `cryptography`.

1. Pick a sealed bundle (e.g. `e445m-measurement-gate-2026-11-27`).
2. Run `python3 -I verify_all.py <bundle-dir>` — the manifest signature, every declared file hash,
   the Merkle root and the bundle's own verifier must pass.
3. Run `python3 -I verify_all.py <bundle-dir> --tamper` — a one-byte change must be rejected.
4. Read `*_LIMITATIONS.md` and the hypotheses. If you disagree with a claim, say which one and why.
5. Write an attestation with this schema and sign it with your Ed25519 key:

```json
{"schema":"cain42.external-review.v1",
 "reviewer":{"name":"...","affiliation":"...","key_fingerprint":"..."},
 "bundle":{"name":"...","merkle_root":"...","seal":"OMEGA-..."},
 "checks":{"verifier":"pass","tamper":"rejected"},
 "verdict":"AGREE" | "DISAGREE" | "PARTIAL",
 "notes":"...","reviewed_at":"..."}
```

6. Send the attestation and your public key out of band. CAIN-42 verifies it with
   `verify_attestation.py` and publishes it beside the bundle; a verdict is never edited.

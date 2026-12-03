# OMEGA-sealed CAIN-42 research evidence (2026-11-23)

Owner rule: inside CAIN-42 only OMEGA-sealed evidence has value; an unsealed result is invalid.

For every published research bundle CAIN-42 re-ran the bundle's own standalone verifier and the IP-exposure guard,
recorded the decision in the gateway's signed evidence store (tenant `cain42-publications`) and issued a numbered OMEGA
SEAL bound to the bundle's Merkle root (or its manifest / SHA256SUMS hash). YES only if every check passed.

- `INDEX.json`: every bundle, its seal number, YES/NO, the verifier result and the binding.
- `seals/<bundle>.json`: the seals. `pinned-keys.json`: the gateway decision key(s). `verify_omega_seal.py`: verifier.

```
python3 -I verify_omega_seal.py seals/e157-research-organism-2026-11-23.json --keys pinned-keys.json
```

A seal certifies that the bundle passed its own verifier when sealed (`sealed_at`); it does not certify the original
publication date or that a study's claims hold beyond what its verifier checks. E148 is sealed NO: its agent source was
withdrawn from public serving (owner directive), so its public bundle can no longer be re-verified in full.
AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL.

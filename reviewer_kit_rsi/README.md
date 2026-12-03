# RSI reviewer kit

One command re-checks four sealed records from clean copies:

```
python3 verify_rsi_kit.py --repo /path/to/cain-studio-platform
```

It copies each bundle to a temporary directory, runs the bundle's **own** verifier with
`python3 -I`, and checks the OMEGA seal is ALLOWED with a Merkle root matching the bundle.
It prints `PASS/FAIL` per record and a JSON report.

| record | bundle | verifier |
|---|---|---|
| RSD-1 | `rsd-rsi-decidability-2026-11-30` | `verify_rsd_offline.py` |
| SIA-1 | `sia-1-adaptive-allocation-2026-11-30` | `verify_sia_offline.py` |
| SIA-2 | `sia2-sparse-discovery-2026-11-30` | `verify_sia2_offline.py` |
| SIA-3 | `sia3-discovery-cost-2026-11-30` | `verify_sia3_offline.py` |

**What this proves:** the records re-verify from clean copies, the seals are ALLOWED, and
the roots match. **What it does not prove:** it is not an independent external review, it
does not re-execute the engines (record-level), and it is the same team's kit.

To sign an external attestation, use `ATTESTATION_TEMPLATE.json` and the
`cain42.external-review.v1` schema; publish it unedited beside the record.

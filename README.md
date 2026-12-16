# CAIN-42 — Verifier Kits

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.** Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism)

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

- `omega-publication-seals/`: the OMEGA seal index (700+ seals), per-seal signed files, pinned keys and `verify_omega_seal.py`.
- `reviewer_kit/`, `reviewer_kit_rsi/`: clean-copy reproduction kits that copy each bundle, run its own verifier under `python3 -I` and check the seal and Merkle root. They also ship the `cain42.external-review.v1` attestation template.

External reviewers are welcome; a FAIL is published as readily as a PASS. See https://cainstudio.online/review-rsi.html. **External verification of this repository: open.**

## External verification of CAIN-42
[Amanda](https://github.com/cainstudio/cain-42-external-review-ledger) signed a paid offline review of 100 public repositories (165 checks, 8 December 2026). [Darla Brown](https://zenodo.org/records/25246277) signed a reproduction of the frozen KSR-81R engine (15 December 2026; raw output not public yet). Neither covered this repository.

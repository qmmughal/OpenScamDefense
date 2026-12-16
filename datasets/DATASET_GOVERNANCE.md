# Dataset Governance & Privacy Review (`datasets/DATASET_GOVERNANCE.md`)

Every dataset published or evaluated by OpenScamDefense must satisfy:

1. **Documented Provenance & License:** License compatibility tracked in `THIRD_PARTY_LICENSES.md`.
2. **Zero Victim PII:** Real victim messages, emails, phone numbers, SSNs, and card numbers must never be stored or uploaded without explicit lawful consent and complete scrubbing.
3. **Train / Evaluation Disjointness:** Training splits must never overlap with `OpenScamBench` evaluation fixtures (`synthetic_eval_v1.jsonl` / `synthetic_eval_v2.jsonl`).
4. **Automated Gate:** Run `python datasets/validate_dataset.py` in CI before accepting dataset changes.

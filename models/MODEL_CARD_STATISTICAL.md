# Model Card: Local Statistical Naive Bayes (`local-statistical-nb-v1`)

- **License:** Apache-2.0
- **Training Data:** `models/synthetic_train_v1.jsonl` (30 100% synthetic fixtures, strictly disjoint from `OpenScamBench` v1/v2).
- **Compute:** CPU-only (<1 ms per text sample, <5 MB RAM).
- **Security Policy:** Pure Python arithmetic; `trust_remote_code=False` enforced by `ModelRegistry`.
- **Limitations:** Small synthetic corpus; used solely as an optional advisory signal alongside deterministic rules and cannot override critical rule indicators.

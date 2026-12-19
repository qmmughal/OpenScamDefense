# Dataset Contribution Guide

OpenScamBench enforces strict privacy, provenance, and leakage hygiene across all JSONL datasets.

## Requirements
1. **Zero PII**: Run `benchmarks/pii_redactor.py` and `datasets/validate_dataset.py` before opening a PR. Never submit victim phone numbers, emails, IDs, or private messages.
2. **Disjoint Splits**: Do not reuse `content`, `url`, `campaign_id`, or phishing `domain` values across `train`, `eval`, and `holdout` splits (`benchmarks.runner.check_split_hygiene`).
3. **Provenance & Licensing**: Document `origin` (`synthetic`, `consented_public`, or `lawful_curated`) and include a dataset card (`DATASET_CARD_*.md`).
4. **Hard Negatives**: Pair scam examples with legitimate transactional notices so false-positive rate (FPR) is reported honestly.

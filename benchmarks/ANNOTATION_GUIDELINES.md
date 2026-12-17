# OpenScamBench Annotation & Privacy Guidelines

1. **Zero Personal Identifiers (PII)**: Never include real victim names, personal email addresses, national IDs, payment card numbers, account PINs, or private phone numbers. Run `benchmarks/pii_redactor.py` and `datasets/validate_dataset.py` before committing any dataset change.
2. **Label Provenance Separation**:
   - Mark `origin: "synthetic"` vs `origin: "consented_public"` or `origin: "lawful_curated"`.
   - Never mix `synthetic_train_v1.jsonl` rows into `eval` or `holdout` splits.
3. **Campaign & Domain Split Hygiene**:
   - Do not assign the same `campaign_id` or phishing `domain` across different splits (`train`, `eval`, `holdout`).
4. **Legitimate Hard Negatives**:
   - Include benign transactional messages (real OTP notices instructing never to share codes, legitimate delivery updates using official domains, genuine bank/utility bills, security awareness posts) so false-positive rate (FPR) is measured honestly.
5. **Multilingual & Romanized Coverage**:
   - Tag `language` with ISO 639-1 codes (`ur`, `hi`, `ar`, `bn`, `pa`, `fa`, `sw`, etc.) or BCP-47 script tags for Romanized forms (`ur-Latn`, `hi-Latn`).
   - Do not label a language as evaluated unless both positive scam and negative hard-negative examples exist for it.

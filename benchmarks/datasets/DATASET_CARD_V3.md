# Dataset Card: `synthetic_eval_v3.jsonl`

- **Project:** OpenScamBench v3 (OpenScamDefense Stress & Voice/CJK Suite)
- **License:** Apache-2.0
- **Sample Count:** 24 synthetic stress fixtures (14 malicious/scam `label=1`, 10 legitimate hard-negative `label=0`)
- **Coverage:** `zh`, `ja`, `tr`, `vi` scam & benign pairs, `audio` voicemail/phone-scam transcripts & benign voicemails, BEC wire-change fraud, adversarial obfuscation/homographs, email spoofing, and QR phishing.
- **Leakage Control:** Disjoint from `models/synthetic_train_v1.jsonl` and validated by `datasets/validate_dataset.py`.

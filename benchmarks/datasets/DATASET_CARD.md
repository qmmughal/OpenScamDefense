# Dataset Card: `synthetic_eval_v1.jsonl`

- **Project:** OpenScamBench (OpenScamDefense)
- **Version:** `1.0.0`
- **License:** Apache-2.0
- **Sample Count:** 64 synthetic items (44 scam/malicious `label=1`, 20 legitimate/hard-negative `label=0`)
- **Provenance:** 100% hand-authored synthetic fixtures created specifically for OpenScamDefense Milestone 1 benchmarking. **Contains zero real victim messages, credentials, or personal identifiers.**
- **Leakage Policy:** Items are deduplicated by canonical `(input_type, content, url)` key at runner load time; any training split introduced in Milestone 2+ must exclude all hashes present in `synthetic_eval_v1.jsonl`.
- **Coverage:**
  - Phishing & OTP harvesting
  - Financial & gift-card advance-fee fraud
  - Government, delivery, toll, and tech-support impersonation
  - Employment & task scams
  - Cryptocurrency seed-phrase & doubler fraud
  - Romance & pig-butchering grooming
  - Fake shopping & off-platform payments
  - Homograph (Punycode/Greek/Cyrillic), typosquatting, `@` userinfo, raw IP, and double-extension URLs
  - Adversarial prompt-injection & zero-width obfuscation cases
  - Multilingual cues (Spanish, French, German, Romanized Urdu) + legitimate non-English messages
  - Hard-negative legitimate messages (real 2FA alerts advising not to share codes, normal job interviews, official `.gov`/brand URLs)

# Dataset Card: `synthetic_eval_v2.jsonl`

- **Project:** OpenScamBench v2 (OpenScamDefense Milestone 3)
- **License:** Apache-2.0
- **Sample Count:** 40 synthetic multimodal & multilingual fixtures (30 malicious/scam `label=1`, 10 legitimate hard-negative `label=0`)
- **Modalities Covered:** `text`, `url`, `email` (RFC 5322 `.eml`), `qr` (rendered to PNG via OpenCV and decoded offline during evaluation)
- **Languages Covered:** English (`en`), Spanish (`es`), French (`fr`), German (`de`), Portuguese (`pt`), Arabic (`ar`), Urdu (`ur`), Hindi (`hi`), Indonesian (`id`), Russian (`ru`)
- **Leakage Control:** Disjoint from `models/synthetic_train_v1.jsonl` and verified by `datasets/validate_dataset.py`.

# OpenScamBench Reproducible Leaderboard

- **OpenScamDefense Version**: `1.0.0`
- **Generated At (UTC)**: `2026-12-19T22:58:41.151294+00:00`
- **Python / Platform**: `Python 3.12.10` on `Windows 11 (AMD64)`
- **Configuration**: Rules-only baseline (`DetectionPipeline()`, CPU-only, offline, zero remote API calls)
- **Dataset Labeling Note**: All rows below measure the labeled synthetic and sanitized hard-negative splits documented in `benchmarks/datasets/`; scores are reproducible on these suites and do not claim general real-world population accuracy.

| Suite | Dataset | Samples | Accuracy | Precision | Recall | F1 | PR-AUC | Brier | ECE | Legitimate FPR | Mean Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 (Core Text & URL) | `synthetic_eval_v1.jsonl` | 64 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0485 | 0.1424 | 0.0000 | 0.43 ms |
| v2 (Multilingual & Adversarial) | `synthetic_eval_v2.jsonl` | 40 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0477 | 0.1477 | 0.0000 | 2.85 ms |
| v3 (Multimodal & Audio/Email/QR) | `synthetic_eval_v3.jsonl` | 24 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0207 | 0.0824 | 0.0000 | 2.27 ms |
| v4 (19 Languages & Hard Negatives) | `hard_negatives_and_multilingual_v4.jsonl` | 43 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0706 | 0.1746 | 0.0000 | 0.22 ms |

## Reproduce Locally

```bash
python -m openscamdefense.benchmarks.leaderboard --output benchmarks/results/LEADERBOARD.md
```

# Measured Language Capabilities

- **OpenScamDefense Version**: `0.5.0`
- **Measured At (UTC)**: `2026-12-17T02:07:13.086208+00:00`
- **Methodology**: Measured directly against OpenScamBench `v1`–`v4` synthetic and sanitized hard-negative splits using `DetectionPipeline()` (offline rules-only baseline). Languages are only marked benchmarked where both positive scam cases and legitimate negative cases exist.

| Language Code | Language Name | Samples (Pos / Neg) | Recall | Legitimate FPR | Status |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `ar` | Arabic | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `bn` | Bengali | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `de` | German | 5 (3 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `en` | English | 106 (73 / 33) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `es` | Spanish | 6 (4 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `fa` | Persian | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `fr` | French | 5 (3 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `hi` | Hindi | 3 (2 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `hi-Latn` | Hinglish | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `id` | Indonesian | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `ja` | Japanese | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `pa` | Punjabi | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `pt` | Portuguese | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `ru` | Russian | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `sw` | Swahili | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `tr` | Turkish | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `ur` | Urdu | 3 (2 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `ur-Latn` | Roman Urdu | 2 (1 / 1) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `vi` | Vietnamese | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |
| `zh` | Chinese | 4 (2 / 2) | 1.0000 | 0.0000 | Benchmarked (Rule + Eval) |

# Dataset Card: `hard_negatives_and_multilingual_v4.jsonl`

- **Version**: v0.8.0 (`v4`)
- **Origin / License**: Original synthetic & sanitized hard-negative fixtures authored for OpenScamDefense under **Apache 2.0**. Contains **no scraped private conversations** and **no personal PII**.
- **Scope & Coverage**:
  - Covers all **19 priority languages + Romanized forms** (`en`, `ur`, `ur-Latn`, `hi`, `hi-Latn`, `ar`, `es`, `fr`, `de`, `pt`, `tr`, `zh`, `ja`, `bn`, `pa`, `fa`, `id`, `vi`, `sw`).
  - Covers all **13 regional country packs** (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`).
  - Includes challenging **legitimate hard-negative** notifications (official OTP reminders, Raast/UPI/PIX/Interac receipts using verified domains, tax/bank/security-education alerts).
  - Separately tagged `split: "eval_v4"` with campaign/domain disjointness verified by `benchmarks.runner.check_split_hygiene`.
- **Known Limitations**:
  - Synthetic and sanitized samples do not capture every real-world colloquial phrasing, background audio artifact, or evolving underground campaign. Stage 2/3/4 real-world consented corpus expansion remains ongoing.

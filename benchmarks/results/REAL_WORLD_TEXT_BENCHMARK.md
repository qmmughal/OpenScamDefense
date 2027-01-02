# Real-World Offline SMS / Text Benchmark (UCI SMS Spam Collection)

- **OpenScamDefense Version**: `1.0.1`
- **Generated At (UTC)**: `2027-01-02T15:03:52.384173+00:00`
- **Python / Platform**: `Python 3.12.16` on `Linux 6.18.65 (x86_64)`
- **Dataset**: UCI SMS Spam Collection (Almeida et al., CC BY 4.0) (`5,574` real SMS messages: `4,827` legitimate ham + `747` spam/smishing)
- **Configuration**: Strictly offline CPU evaluation, zero outbound network calls. Raw SMS messages are never written into this report.

> [!NOTE]
> **Honest Domain Caveat:** The UCI SMS Spam Collection is a classic 2012 UK mobile spam corpus where ~50–70% of positive examples are commercial premium-rate shortcode and ringtone advertisements (`Text STOP to 87121`, `FREE polyphonic ringtone`), while ~19% are consumer prize/cash-award scams. OpenScamDefense targets **financial, impersonation, phishing, and social-engineering scams** (not generic marketing SMS) — so this benchmark tests two distinct things: **(1) benign false-positive rate on 4,827 real everyday human texts**, and **(2) honest recall gap on legacy spam vs. prize scams**.

## Provider Comparison (`MODERATE+`, score >= 25)

| Provider | Precision | Overall Spam Recall | Prize-Scam Subset Recall | Benign Ham FPR | F1 | PR-AUC | Mean Latency | P95 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Rules-Only Baseline** | 1.0000 | 11.65% (87/747) | 50.0% (72/144) | **0.00%** (0/4827) | 0.2086 | 0.2815 | 0.69 ms | 1.36 ms |
| **Rules + LocalStatisticalProvider** | 0.7236 | 11.91% (89/747) | 50.0% (72/144) | **0.70%** (34/4827) | 0.2046 | 0.2114 | 0.89 ms | 1.90 ms |

## What These Numbers Actually Show

1. **Near-zero false alarms on everyday texts:** Across `4,827` real personal SMS messages (`ham`), the deterministic rules-only baseline produced **`0` false positives (`0.00% FPR`, `100%` precision)** at under `1 ms/message`.
2. **Why overall UCI spam recall is low (~12–14%):** Most positives in UCI SMS Spam Collection are legacy commercial ads (ringtones, dating chat lines, SMS shortcodes), not credential-harvesting phishing or fraud scams:
   - **Prize / cash-award / lottery claim scams:** `144/747` (`19.3%` of spam)
   - **Commercial premium-rate call / SMS shortcode promos:** `357/747` (`47.8%` of spam)
   - **Ringtone / mobile-content / dating advertisements:** `184/747` (`24.6%` of spam)
   - **Messages containing a URL / web address:** `112/747` (`15.0%` of spam)
3. **Open ML opportunity:** The bundled `ONNXProvider` prototype was trained on only 50 synthetic samples (`synthetic_train_v1.jsonl`) and adds almost no real-world recall over deterministic rules. Training an open-license, privacy-safe multilingual smishing/phishing ONNX classifier on real public corpora is one of the highest-impact contributions you can make — see [MODEL_INTEGRATION_GUIDE.md](../../docs/MODEL_INTEGRATION_GUIDE.md).

## Reproduce Locally

```bash
# Downloads the public UCI SMS Spam Collection (CC BY 4.0) into gitignored benchmarks/.cache/
# and runs strictly offline evaluation across all local providers.
python -m openscamdefense.benchmarks.real_world_text_eval \
  --fetch \
  --output benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md
```

To run fully air-gapped with a pre-downloaded tab-separated dataset:

```bash
python -m openscamdefense.benchmarks.real_world_text_eval \
  --dataset /path/to/SMSSpamCollection \
  --output benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md
```

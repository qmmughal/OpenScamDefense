# Real-World Offline URL Benchmark (OpenPhish + PhishTank + Tranco)

- **OpenScamDefense Version**: `1.0.1`
- **Generated At (UTC)**: `2027-01-02T14:58:49.212441+00:00`
- **Python / Platform**: `Python 3.12.16` on `Linux 6.18.65 (x86_64)`
- **Configuration**: Strictly offline lexical rules only (DetectionPipeline(), zero threat-intel feeds, zero network requests during evaluation)
- **Total Evaluated URLs**: `4,229` (`2,000` Tranco top legitimate domains + `2,229` unique live phishing URLs)

> [!NOTE]
> Unlike `OpenScamBench v1–v4` (small synthetic regression fixtures), this benchmark tests **unseen, live public phishing feeds** against **top-ranked legitimate domains** with **zero threat-intel feeds loaded** and **zero outbound network requests**. Active phishing URLs are never written into this report.

## Per-Dataset Results (Strictly Offline Lexical Rules)

| Dataset | Role | Samples | Flagged `MODERATE+` | Flagged `HIGH+` | Mean Latency | P95 Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Tranco Top 2,000** | Benign (lower is better) | 2,000 | 10 (0.50% FPR; 0.30% excl. URL shorteners) | 2 (0.10% FPR) | 0.87 ms | 1.36 ms |
| **OpenPhish** | Active phishing (higher is better) | 236 | 86 (36.44% recall) | 44 (18.64% recall) | 1.52 ms | 2.98 ms |
| **PhishTank** | Verified phishing (higher is better) | 2,000 | 758 (37.90% recall) | 50 (2.50% recall) | 1.24 ms | 2.45 ms |

## Combined Classification Metrics

- **PR-AUC**: `0.6367`

| Operating Threshold | Precision | Recall | F1 | Benign FPR | TP | FP | TN | FN |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`MODERATE+` (score >= 25)** | 0.9883 | 0.3786 | 0.5475 | 0.0050 | 844 | 10 | 1990 | 1385 |
| **`HIGH+` (score >= 55)** | 0.9792 | 0.0422 | 0.0809 | 0.0010 | 94 | 2 | 1998 | 2135 |

## Why Offline Lexical Rules Miss ~60% of Live Phishing URLs

Pure offline lexical URL inspection catches lookalike domains, homographs, typosquats, raw IPs, high-abuse TLDs, and randomized throwaway domains in under ~1–2 ms with zero network calls. However, it has an honest structural ceiling:

- **Abused PaaS / free-hosting platforms:** In this run, **48/150 (32.0%)** of missed OpenPhish URLs and **276/1242 (22.2%)** of missed PhishTank URLs were hosted on legitimate shared platforms (such as `pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`, `workers.dev`, `storage.googleapis.com`) with no brand impersonation in the hostname.
- **Compromised or generic domains:** Many remaining misses are clean-looking `.com` / `.io` / `.cc` domains whose maliciousness lives in the webpage HTML/login form or sender context rather than the URL string alone.
- **Takeaway:** A **LOW** URL-only score is never a guarantee of safety. In practice, OpenScamDefense is designed to pair offline URL heuristics with **message/email/screenshot context** (`analyze-text`, `analyze-email`, `analyze-image`) and **opt-in local threat-intelligence feeds** (`OpenScamIntel` offline OpenPhish/PhishTank/URLhaus ingestion).

### Missed Phishing Breakdown (Aggregate Counts Only)

- **OpenPhish top missed shared hosts:** `pages.dev` (19), `blogspot.com` (12), `gitbook.io` (5), `netlify.app` (4), `vercel.app` (4), `workers.dev` (3)
- **OpenPhish top missed TLDs:** `.com` (32), `.pages.dev` (19), `.blogspot.com` (12), `.io` (10), `.et` (7), `.homes` (6)
- **PhishTank top missed shared hosts:** `vercel.app` (50), `weebly.com` (46), `bolt.host` (31), `gitbook.io` (26), `pages.dev` (19), `storage.googleapis.com` (19)
- **PhishTank top missed TLDs:** `.com` (477), `.cc` (157), `.io` (63), `.vercel.app` (50), `.site` (43), `.host` (33)

## Benign False Positives on Tranco Top Domains

Out of `2,000` Tranco top domains, `4` were intentional `MODERATE` warnings on public URL shorteners (`bit.ly`, `t.co`, `goo.gl`, `tinyurl.com`), and `6` were non-shortener false positives:

| Domain | Risk Category | Score | Triggered Indicator(s) |
| :--- | :--- | ---: | :--- |
| `behance.net` | `high` | 72.0 | `url_brand_typosquat` |
| `ficbook.net` | `high` | 72.0 | `url_brand_typosquat` |
| `18comic.vip` | `moderate` | 34.0 | `url_suspicious_tld` |
| `filesdl.top` | `moderate` | 34.0 | `url_suspicious_tld` |
| `downloadpage.xyz` | `moderate` | 34.0 | `url_suspicious_tld` |
| `bpexch.xyz` | `moderate` | 34.0 | `url_suspicious_tld` |

## Reproduce Locally

```bash
# Downloads today's live OpenPhish, PhishTank, and Tranco Top 1M feeds into gitignored benchmarks/.cache/
# and runs strictly offline URL evaluation (no suspicious URL is ever visited).
python -m openscamdefense.benchmarks.real_world_url_eval \
  --fetch \
  --tranco-limit 2000 \
  --phishtank-limit 2000 \
  --output benchmarks/results/REAL_WORLD_URL_BENCHMARK.md
```

To run fully air-gapped with pre-downloaded local files:

```bash
python -m openscamdefense.benchmarks.real_world_url_eval \
  --openphish /path/to/openphish.txt \
  --phishtank /path/to/phishtank.csv \
  --tranco /path/to/top-1m.csv \
  --output benchmarks/results/REAL_WORLD_URL_BENCHMARK.md
```

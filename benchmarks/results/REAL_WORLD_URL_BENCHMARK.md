# Real-World Offline URL Benchmark (OpenPhish + PhishTank + Tranco)

- **OpenScamDefense Version**: `1.0.0`
- **Generated At (UTC)**: `2026-12-21T23:59:25.555295+00:00`
- **Python / Platform**: `Python 3.12.16` on `Linux 6.18.65 (x86_64)`
- **Configuration**: Strictly offline lexical rules only (DetectionPipeline(), zero threat-intel feeds, zero network requests during evaluation)
- **Total Evaluated URLs**: `4,300` (`2,000` Tranco top legitimate domains + `2,300` unique live phishing URLs)

> [!NOTE]
> Unlike `OpenScamBench v1–v4` (small synthetic regression fixtures), this benchmark tests **unseen, live public phishing feeds** against **top-ranked legitimate domains** with **zero threat-intel feeds loaded** and **zero outbound network requests**. Active phishing URLs are never written into this report.

## Per-Dataset Results (Strictly Offline Lexical Rules)

| Dataset | Role | Samples | Flagged `MODERATE+` | Flagged `HIGH+` | Mean Latency | P95 Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Tranco Top 2,000** | Benign (lower is better) | 2,000 | 20 (1.00% FPR; 0.80% excl. URL shorteners) | 2 (0.10% FPR) | 0.85 ms | 1.32 ms |
| **OpenPhish** | Active phishing (higher is better) | 300 | 104 (34.67% recall) | 24 (8.00% recall) | 1.93 ms | 3.21 ms |
| **PhishTank** | Verified phishing (higher is better) | 2,000 | 802 (40.10% recall) | 42 (2.10% recall) | 1.17 ms | 2.15 ms |

## Combined Classification Metrics

- **PR-AUC**: `0.6448`

| Operating Threshold | Precision | Recall | F1 | Benign FPR | TP | FP | TN | FN |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`MODERATE+` (score >= 25)** | 0.9784 | 0.3939 | 0.5617 | 0.0100 | 906 | 20 | 1980 | 1394 |
| **`HIGH+` (score >= 55)** | 0.9706 | 0.0287 | 0.0557 | 0.0010 | 66 | 2 | 1998 | 2234 |

## Why Offline Lexical Rules Miss ~60% of Live Phishing URLs

Pure offline lexical URL inspection catches lookalike domains, homographs, typosquats, raw IPs, high-abuse TLDs, and randomized throwaway domains in under ~1–2 ms with zero network calls. However, it has an honest structural ceiling:

- **Abused PaaS / free-hosting platforms:** In this run, **128/196 (65.3%)** of missed OpenPhish URLs and **257/1198 (21.5%)** of missed PhishTank URLs were hosted on legitimate shared platforms (such as `pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`, `workers.dev`, `storage.googleapis.com`) with no brand impersonation in the hostname.
- **Compromised or generic domains:** Many remaining misses are clean-looking `.com` / `.io` / `.cc` domains whose maliciousness lives in the webpage HTML/login form or sender context rather than the URL string alone.
- **Takeaway:** A **LOW** URL-only score is never a guarantee of safety. In practice, OpenScamDefense is designed to pair offline URL heuristics with **message/email/screenshot context** (`analyze-text`, `analyze-email`, `analyze-image`) and **opt-in local threat-intelligence feeds** (`OpenScamIntel` offline OpenPhish/PhishTank/URLhaus ingestion).

### Missed Phishing Breakdown (Aggregate Counts Only)

- **OpenPhish top missed shared hosts:** `pages.dev` (82), `vercel.app` (30), `blogspot.com` (6), `workers.dev` (4), `netlify.app` (1), `duckdns.org` (1)
- **OpenPhish top missed TLDs:** `.pages.dev` (82), `.vercel.app` (30), `.com` (28), `.blogspot.com` (6), `.workers.dev` (4), `.app` (4)
- **PhishTank top missed shared hosts:** `bolt.host` (40), `weebly.com` (39), `vercel.app` (34), `square.site` (28), `gitbook.io` (25), `storage.googleapis.com` (19)
- **PhishTank top missed TLDs:** `.com` (438), `.cc` (161), `.site` (54), `.io` (41), `.host` (40), `.vercel.app` (34)

## Benign False Positives on Tranco Top Domains

Out of `2,000` Tranco top domains, `4` were intentional `MODERATE` warnings on public URL shorteners (`bit.ly`, `t.co`, `goo.gl`, `tinyurl.com`), and `16` were non-shortener false positives:

| Domain | Risk Category | Score | Triggered Indicator(s) |
| :--- | :--- | ---: | :--- |
| `firefox-portal-detection.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `bytefcdn-oversea.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `r2zb9by05ne1mdf3-a.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `cloudflareinsights.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `browser-intake-datadoghq.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `behance.net` | `high` | 72.0 | `url_brand_typosquat` |
| `usgovtrafficmanager.net` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `marketingcloudapis.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `beyondwickedmapping.org` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `ficbook.net` | `high` | 72.0 | `url_brand_typosquat` |
| `18comic.vip` | `moderate` | 34.0 | `url_suspicious_tld` |
| `filesdl.top` | `moderate` | 34.0 | `url_suspicious_tld` |
| `downloadpage.xyz` | `moderate` | 34.0 | `url_suspicious_tld` |
| `bpexch.xyz` | `moderate` | 34.0 | `url_suspicious_tld` |
| `sfmc-marketing.com` | `moderate` | 35.0 | `url_high_entropy_domain` |
| `enable-javascript.com` | `moderate` | 35.0 | `url_high_entropy_domain` |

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

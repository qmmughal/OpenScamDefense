<div align="center">

# 🛡️ OpenScamDefense

**Paste a suspicious text, link, email or QR code and see exactly *why* it looks like a scam.**<br/>
Runs 100% offline. Your messages never leave your device.

[![CI](https://github.com/qmmughal/OpenScamDefense/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/qmmughal/OpenScamDefense/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/openscamdefense?label=pip%20install%20openscamdefense)](https://pypi.org/project/openscamdefense/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/qmmughal/OpenScamDefense?style=social)](https://github.com/qmmughal/OpenScamDefense/stargazers)

[**▶ Try the live demo**](https://huggingface.co/spaces/qmmughal/OpenScamDefense) (runs in your browser, nothing is uploaded) ·
[Quickstart](#quickstart) ·
[How it compares](#why-openscamdefense) ·
[For AI agents (MCP)](#for-developers--ai-agents) ·
[Contribute](#contributing)

<img src="https://raw.githubusercontent.com/qmmughal/OpenScamDefense/main/docs/assets/demo.gif" alt="OpenScamDefense demo: a scam message is pasted and flagged with plain-language reasons" width="860" />

</div>

---

## Quickstart

```bash
pip install openscamdefense

openscamdefense analyze-text "Hi Mum, I dropped my phone, this is my new number. Can you send £300 for rent today?"
openscamdefense analyze-url  "https://paypa1-security-verify.xyz/signin"
```

```text
╭──────────────────────── OpenScamDefense ────────────────────────╮
│ Risk Category: CRITICAL  |  Heuristic Index: 89.6/100           │
│ 3 indicators, including: Unofficial domain containing 'PayPal', │
│ Low-reputation top-level domain '.xyz'                          │
╰─────────────────────────────────────────────────────────────────╯
 HIGH  impersonation   'paypal' appears in the address, but the real
                       owning domain is not paypal.com.
 HIGH  suspicious_url  '.xyz' is frequently abused in short-lived
                       phishing campaigns alongside login keywords.
Recommended: do not sign in; go directly to paypal.com.
```

No account, no API key and no network calls: the URL check never even opens the link.

> [!IMPORTANT]
> A **LOW** result is never a guarantee of safety, and the 0–100 index is an uncalibrated heuristic, not a probability. Always verify unexpected requests through a channel you look up yourself.

## Why OpenScamDefense?

Most scam checkers ask you to upload private messages to a cloud AI and return a verdict you can't inspect. OpenScamDefense works the other way round:

| | **OpenScamDefense** | Cloud scam chatbots (e.g. Scamio, Norton Genie) | Blocklists / URL feeds |
|---|:---:|:---:|:---:|
| Works fully offline | ✅ | ❌ | ⚠️ needs sync |
| Your messages stay on your device | ✅ | ❌ | ✅ |
| Explains *which* signals fired and why | ✅ | ⚠️ free-form prose | ❌ |
| Catches brand-new lookalike domains (homographs, typosquats) | ✅ | ⚠️ | ❌ only known URLs |
| Text, URL, email, QR, screenshot, documents | ✅ | ⚠️ | ❌ URLs only |
| Open source, self-hostable, auditable rules | ✅ Apache-2.0 | ❌ | varies |
| CLI, REST API, SDKs and MCP server for AI agents | ✅ | ❌ | ⚠️ |

More detail in [docs/COMPETITORS.md](docs/COMPETITORS.md).

## What it catches

- **Phishing and lookalike links:** Punycode and Unicode homographs (`аpple.com` written with a Cyrillic "а"), typosquats (`paypa1.com`), `@` userinfo tricks, raw IPs, shorteners, and dangerous `javascript:`/`data:` links. Brand-owned regional domains such as `amazon.co.uk` count as official.
- **Social-engineering texts:** bank/OTP phishing, "Hi Mum, new number" family impersonation, fake delivery and toll notices, government/IRS threats, tech-support scams, job/task scams, romance and pig-butchering, crypto seed-phrase and wallet-drainer lures, gift-card and BEC wire-change fraud, and prompt-injection attempts.
- **Global coverage:** 20 language/script tags (including Urdu, Roman Urdu, Hindi, Hinglish, Arabic, Bengali, Swahili, Turkish, Indonesian and more) and 13 regional country packs (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`). See [measured per-language capability](docs/LANGUAGE_CAPABILITIES.md).
- **More than text:** `.eml` headers and HTML links, QR codes (quishing), screenshot OCR, PDF/DOCX/XLSX documents, exported WhatsApp/Telegram chats and voice transcripts, all analyzed locally.

## For families and everyday users

- **[Live browser demo](https://huggingface.co/spaces/qmmughal/OpenScamDefense):** paste and check with nothing uploaded.
- **Family Protection Mode:** plain language, large text, high contrast, RTL and optional read-aloud, with no surveillance of the protected person.
- **Guided Scam Recovery:** "I already clicked / paid / shared my code, what now?" step-by-step plans for 8 scenarios (`openscamdefense recovery --scenario shared_otp --country US`).
- **Browser extension** for Chrome, Edge and Firefox. Protection is opt-in, and it never reads your history or passwords.

## For developers & AI agents

**Use it as an MCP guard for AI agents.** OpenScamGuard is a 10-tool MCP server that blocks secret and seed-phrase leaks and requires human approval for risky actions:

```json
{
  "mcpServers": {
    "openscamguard": { "command": "openscamdefense", "args": ["mcp-serve"] }
  }
}
```

**Or call it from your stack:**

```bash
openscamdefense serve --port 8000            # REST API, docs at http://127.0.0.1:8000/docs
pip install openscamdefense-sdk              # Python SDK
npm install @qmmughal/openscamdefense-sdk    # TypeScript / JavaScript SDK
dotnet add package OpenScamDefense.Sdk       # .NET 10 SDK
```

<details>
<summary><b>Everything else in the box</b> (threat intel, enterprise, local AI models)</summary>

- **OpenScamIntel:** Ed25519-signed federated threat-intelligence bundles with rollback protection, anti-PII and anti-poisoning guards, STIX 2.1 / TAXII 2.1 / MISP interoperability, and offline OpenPhish / URLhaus / PhishTank parsers.
- **Agent safety adapters:** LangGraph, Semantic Kernel and `.NET 10`.
- **Enterprise:** supplier invoice IBAN-change verifier (never auto-approves), multi-tenant PostgreSQL with RBAC, and zero-PII audit events.
- **Local AI Model Manager:** hardware-aware `LITE` / `STANDARD` / `ADVANCED` profiles, an optional ONNX classifier ([model hub](https://huggingface.co/qmmughal/openscamdefense-model)), and consent-gated speech-to-text.
- **Apps:** accessible React PWA, Capacitor mobile core and a Tauri v2 desktop scaffold.
- **More CLI commands:** `analyze-batch`, `analyze-email`, `analyze-image`, `analyze-document`, `analyze-conversation`, `analyze-voice`, `intel-match`, `countries`, `education`, `hardware-profile`, `models`, `leaderboard`.

</details>

<details>
<summary><b>Install from source</b></summary>

```bash
git clone https://github.com/qmmughal/OpenScamDefense.git
cd OpenScamDefense
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e .
python -m pytest -q

# Web UI (in a second terminal, with the API running)
cd web && npm install && npm run dev
```

</details>

## Benchmarks

### Real-World Offline URL Evaluation (4,229 live URLs, zero threat feeds)

Evaluated strictly offline with lexical rules only (zero network calls, zero threat-intel feeds loaded) against **2,000 Tranco top legitimate domains**, **236 active OpenPhish URLs**, and **2,000 recent verified PhishTank URLs** ([full report & reproduce command](benchmarks/results/REAL_WORLD_URL_BENCHMARK.md)):

| Split | Samples | Flagged (`MODERATE+`) | Flagged (`HIGH+`) | Mean Latency |
| :--- | ---: | ---: | ---: | ---: |
| **Tranco Top 2,000** (benign — lower is better) | 2,000 | **0.50% FPR** *(0.30% excl. URL shorteners)* | **0.10% FPR** | 0.87 ms |
| **OpenPhish** (active phishing) | 236 | **36.44% recall** | 18.64% recall | 1.52 ms |
| **PhishTank** (verified phishing) | 2,000 | **37.90% recall** | 2.50% recall | 1.24 ms |
| **Combined** (`MODERATE+` / `PR-AUC 0.6367`) | 4,229 | **98.83% precision · 37.86% recall · 0.5475 F1** | 97.92% prec · 4.22% rec | ~1.1 ms |

Why does pure offline URL inspection miss ~60% of live phishing URLs? Roughly a quarter to a third of missed phishing URLs were hosted on legitimate PaaS platforms (`pages.dev`, `vercel.app`, `weebly.com`, `blogspot.com`) with no brand typosquatting in the hostname — an inherent ceiling of URL-only lexical heuristics. That is why OpenScamDefense pairs URL checks with message/email/screenshot context and opt-in local threat-intel feeds (`OpenScamIntel`), and openly lists every remaining Tranco false positive in [REAL_WORLD_URL_BENCHMARK.md](benchmarks/results/REAL_WORLD_URL_BENCHMARK.md).

### Real-World Offline SMS Evaluation (5,574 real messages, UCI SMS Spam Collection)

Evaluated strictly offline on **4,827 legitimate everyday SMS messages** and **747 spam/smishing messages** ([full report & reproduce command](benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md)):

- **Rules-only baseline (`0.69 ms/msg`):** **`0.00%` benign FPR (`0 / 4,827` false alarms)**, **`100%` precision**, **`50.0%` recall on prize/cash-award scams** (`72 / 144`), and **`11.65%` overall recall** on legacy 2012 UK commercial/shortcode/ringtone SMS spam (which is largely telemarketing ads rather than financial/impersonation scams).

### Synthetic Regression Suites (`OpenScamBench v1–v4`)

`OpenScamBench` v1–v4 (24–64 samples each, [datasets on Hugging Face](https://huggingface.co/datasets/qmmughal/openscamdefense-datasets)) are **small, synthetic regression suites**. Passing them verifies rule coverage on labeled fixtures — **not** real-world population accuracy. Full results: [LEADERBOARD.md](benchmarks/results/LEADERBOARD.md).

## Contributing

The most valuable contributions are **real-world examples the detector gets wrong** (sanitized, with no personal data) and **regional country packs**. Good places to start:

- [Good first issues](https://github.com/qmmughal/OpenScamDefense/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), e.g. Philippines, Malaysia and Singapore country packs, hard-negative benchmark samples, and accessibility checks
- [Country pack guide](docs/COUNTRY_PACK_GUIDE.md) · [Dataset contribution guide](docs/DATASET_CONTRIBUTION_GUIDE.md) · [Plugin development](docs/PLUGIN_DEVELOPMENT.md)
- [Discussions & call for researchers](https://github.com/qmmughal/OpenScamDefense/discussions/11)

**If this could protect someone you know, please ⭐ star the repo.** It helps other people find it.

## Known Limitations & Security Boundaries (`v1.0.0`)

- **Heuristic, Uncalibrated Risk Scores:** Risk indices (`0–100`) are deterministic/heuristic indices, not calibrated probabilities. A **LOW** score is **never** a guarantee of safety.
- **Synthetic Benchmark Caveat:** Real-world unseen phishing campaigns, novel social engineering scripts, and noisy images/audio will produce lower recall and higher false positives than the synthetic `v1–v4` fixtures.
- **Tiered Language Support:** Language coverage varies by tier (pattern rules, Romanized variants, country packs, and hard-negative test coverage); inspect [docs/LANGUAGE_CAPABILITIES.md](docs/LANGUAGE_CAPABILITIES.md) for measured per-language capability levels.
- **Voice & Deepfake Indicators:** Audio manipulation and deepfake heuristics are research-grade risk signals only and **never** prove a speaker's identity or authenticity. Raw speech-to-text model weights (`Whisper` / `faster-whisper` / `whisper.cpp`) require explicit user download approval.
- **Optional Host Dependencies & Native Toolchains:** PostgreSQL multi-tenant storage requires optional `psycopg[binary]`. Native mobile builds (`.apk`/`.ipa`) require Android SDK/Gradle or macOS/Xcode, and native Tauri desktop installers (`.msi`/`.dmg`/`.AppImage`) require Rust/Cargo on the target OS.
- **Enterprise Production Readiness:** Enterprise multi-tenant deployments enforce tenant-scoped organization ownership, RBAC, and zero-PII audit events, and should still undergo an independent security review prior to high-risk production rollout.
- **Financial & Agent Safety Invariants:** OpenScamDefense and `OpenScamGuard` never auto-approve invoices, initiate payments, request seed phrases/OTPs/passwords, or allow a low AI score to override deterministic critical safety rules.

## Frequently Asked Questions (FAQ)

### Does OpenScamDefense visit suspicious links or upload my messages to cloud AI APIs?
No. Core URL, email, QR, document, conversation, and text analysis runs 100% locally offline without opening suspicious links or sending user content to external paid AI APIs.

### How is OpenScamDefense different from closed-source tools like Bitdefender Scamio or Norton Genie?
OpenScamDefense is Apache-2.0 open source, self-hostable, free of mandatory telemetry, explicitly warns when risk scores are uncalibrated heuristics, detects prompt-injection attempts, exposes a 10-tool `OpenScamGuard` MCP server for AI agents, and provides open STIX 2.1 / TAXII 2.1 / MISP threat-intelligence interoperability.

### Can developers integrate OpenScamDefense without using the web UI?
Yes. Developers can integrate via the REST API (`/api/v1/analyze/*`), the CLI (`openscamdefense`), the 10-tool MCP server (`openscamdefense mcp-serve`), the Python SDK (`openscamdefense-sdk`), the `.NET 10` SDK (`OpenScamDefense.Sdk`), or the zero-dependency TypeScript SDK (`@qmmughal/openscamdefense-sdk`).

## Documentation

- [llms.txt](llms.txt) — Machine-readable summary for AI assistants & search engines
- [IMPLEMENTATION_STATUS.md](docs/project/IMPLEMENTATION_STATUS.md) — Phase 6–10 `v1.0.0` verification status
- [PROJECT_STATUS.md](docs/project/PROJECT_STATUS.md) — Live component & release status
- [ROADMAP.md](ROADMAP.md) — Phases 1–10 roadmap
- [benchmarks/results/REAL_WORLD_URL_BENCHMARK.md](benchmarks/results/REAL_WORLD_URL_BENCHMARK.md) — Real-world offline URL benchmark (OpenPhish + PhishTank + Tranco Top 2,000)
- [benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md](benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md) — Real-world offline SMS benchmark (5,574 messages, UCI SMS Spam Collection)
- [benchmarks/results/LEADERBOARD.md](benchmarks/results/LEADERBOARD.md) — Reproducible synthetic `OpenScamBench` v1–v4 leaderboard
- [docs/LANGUAGE_CAPABILITIES.md](docs/LANGUAGE_CAPABILITIES.md) — Measured per-language & script capabilities
- [docs/COUNTRY_PACK_GUIDE.md](docs/COUNTRY_PACK_GUIDE.md) — Contributing regional country packs
- [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) — Writing custom `BaseDetector` plugins & architecture reference
- [docs/MODEL_INTEGRATION_GUIDE.md](docs/MODEL_INTEGRATION_GUIDE.md) — Integrating local AI models safely
- [docs/DATASET_CONTRIBUTION_GUIDE.md](docs/DATASET_CONTRIBUTION_GUIDE.md) — Privacy-safe dataset contribution rules
- [docs/RESEARCHER_CALL.md](docs/RESEARCHER_CALL.md) — Call for cybersecurity researchers & outreach templates ([Discussions #11](https://github.com/qmmughal/OpenScamDefense/discussions/11))
- [docs/STORE_SUBMISSION_KIT.md](docs/STORE_SUBMISSION_KIT.md) — Chrome, Edge & Firefox extension store submission kit (`v1.0.0`)
- [docs/DISTRIBUTION_KIT.md](docs/DISTRIBUTION_KIT.md) — YouTube, MCP directory, Awesome list & `Show HN` kit
- [docs/articles/devto-openscamdefense-v1.md](docs/articles/devto-openscamdefense-v1.md) — Dev.to technical launch article
- [RESEARCH.md](docs/RESEARCH.md) — Competitive, dataset, model & standards research
- [COMPETITORS.md](docs/COMPETITORS.md) — Feature & privacy comparison matrix
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design & monorepo structure
- [SECURITY.md](SECURITY.md) — Threat model, defensive controls & vulnerability disclosure
- [PRIVACY.md](PRIVACY.md) — Privacy-by-design commitments

## License

Original source code is licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for dependencies, datasets, and model license tracking.

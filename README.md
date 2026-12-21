# OpenScamDefense

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/qmmughal/OpenScamDefense/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/qmmughal/OpenScamDefense/actions/workflows/ci.yml)
[![Security & Privacy Gate](https://github.com/qmmughal/OpenScamDefense/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/qmmughal/OpenScamDefense/actions/workflows/security.yml)
[![PyPI](https://img.shields.io/pypi/v/openscamdefense?label=PyPI%20openscamdefense)](https://pypi.org/project/openscamdefense/)
[![PyPI SDK](https://img.shields.io/pypi/v/openscamdefense-sdk?label=PyPI%20SDK)](https://pypi.org/project/openscamdefense-sdk/)
[![NuGet](https://img.shields.io/nuget/v/OpenScamDefense.Sdk?label=NuGet%20.NET%20SDK)](https://www.nuget.org/packages/OpenScamDefense.Sdk/)
[![npm](https://img.shields.io/npm/v/%40qmmughal%2Fopenscamdefense-sdk?label=npm%20SDK)](https://www.npmjs.com/package/@qmmughal/openscamdefense-sdk)
[![Hugging Face Space](https://img.shields.io/badge/Hugging%20Face-Live%20Demo-yellow)](https://huggingface.co/spaces/qmmughal/OpenScamDefense)

**OpenScamDefense** is an open-source, local-first, privacy-preserving scam detector, offline phishing URL checker, and explainable threat-intelligence platform. Built for individuals, elderly users, developers, researchers, and security teams, it analyzes suspicious SMS/smishing messages, phishing emails (`.eml`), lookalike links, QR codes (quishing), screenshots, and voice transcripts **without mandatory paid AI APIs, cloud uploads, or telemetry**.

> [!IMPORTANT]
> **Safety & Limitations Notice:** OpenScamDefense is a defensive risk-assessment tool. A **LOW** risk assessment is **never** a guarantee of safety, and numeric risk scores (`0–100`) are uncalibrated heuristic indices—not calibrated probabilities. Always verify unexpected requests through an official channel you look up independently.

## Demo

<p align="center">
  <img src="docs/assets/demo.gif" alt="OpenScamDefense v1.0.0 local-first scam defense demo" width="900" />
</p>

<p align="center">
  <a href="docs/assets/openscamdefense-demo-60s.mp4">Watch the 60-second walkthrough (MP4, 1.5 MB)</a> &bull;
  <a href="https://huggingface.co/spaces/qmmughal/OpenScamDefense">Live zero-upload browser demo</a> &bull;
  <a href="https://github.com/qmmughal/OpenScamDefense/discussions/11">Discussions &amp; Researcher Call</a>
</p>

## Live Ecosystem & Installations

- **Live Browser Demo (Zero Upload):** https://huggingface.co/spaces/qmmughal/OpenScamDefense
- **Core CLI & REST API (`pip install openscamdefense`):** https://pypi.org/project/openscamdefense/
- **Python SDK (`pip install openscamdefense-sdk`):** https://pypi.org/project/openscamdefense-sdk/
- **.NET 10 SDK (`dotnet add package OpenScamDefense.Sdk`):** https://www.nuget.org/packages/OpenScamDefense.Sdk/
- **TypeScript SDK (`npm install @qmmughal/openscamdefense-sdk`):** https://www.npmjs.com/package/@qmmughal/openscamdefense-sdk
- **ONNX Model Hub:** https://huggingface.co/qmmughal/openscamdefense-model
- **Synthetic Evaluation Datasets (`OpenScamBench`):** https://huggingface.co/datasets/qmmughal/openscamdefense-datasets

## Key Capabilities

- **Offline Phishing URL & Homograph Checker:** Detects Punycode (`xn--`), Cyrillic/Greek Unicode homographs, leetspeak/edit-distance typosquatting, `@` userinfo deception, raw/private/metadata IPs, URL shorteners, and dangerous schemes (`javascript:`, `data:`) with **zero outbound network requests**.
- **Explainable Text & Social-Engineering Detection:** Identifies phishing/OTP harvesting, gift-card, BEC wire-change & advance-fee fraud, government/bank/postal impersonation, employment task scams, romance/pig-butchering grooming, crypto seed-phrase theft, fake shopping, and prompt-injection attempts across **20 language/script tags** (19 priority languages + Romanized Urdu/Hindi) and **13 regional country packs** (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`).
- **Multimodal Offline Inspection:** Parses RFC 5322 `.eml` headers/HTML anchors/attachments, extracts QR codes with OpenCV, performs local CPU screenshot OCR (`RapidOCR`) + UI form-box visual phishing fusion, inspects multi-turn conversations, analyzes PDF/DOCX/XLSX documents statically, and checks voice transcripts + PCM WAV heuristics with consent-gated STT adapters.
- **OpenScamIntel & OpenScamGuard:** Federated Ed25519 signed threat-intelligence bundles with rollback protection, anti-PII/anti-poisoning guards, appeal workflow, offline OpenPhish/URLhaus/PhishTank parsers, plus a **10-tool JSON-RPC 2.0 MCP server** with LangGraph, Semantic Kernel, and `.NET 10` agent safety adapters.
- **Human Safety, Recovery, Enterprise & Local AI Manager:** Family Protection Mode (plain language, voice alerts, zero surveillance), Guided Scam Recovery Assistant (8 scenarios, zero secret collection), local scam awareness quizzes, enterprise supplier invoice IBAN-change verifier (`auto_approved=False`), multi-tenant PostgreSQL adapter, and hardware-aware `LITE` / `STANDARD` / `ADVANCED` Local Model Manager.
- **Multi-Platform Ecosystem:** FastAPI REST API, Click+Rich CLI (`mcp-serve`, `recovery`, `hardware-profile`, `education`, `countries`, `leaderboard`), accessible React PWA (Large Text, Dark Mode, High Contrast, RTL), Chrome/Edge/Firefox extensions (opt-in protection, zero history/password reads), Capacitor mobile core, Tauri v2 desktop scaffold, and Python / TypeScript / Browser JS / `.NET 10` SDKs.

## 5-Minute Quickstart

### 1. Install SDKs or Core CLI

```powershell
# Core CLI & REST API (Python 3.10+)
pip install openscamdefense

# Python SDK (lightweight HTTP client)
pip install openscamdefense-sdk

# .NET 10 SDK
dotnet add package OpenScamDefense.Sdk

# TypeScript / JavaScript SDK (Node.js)
npm install @qmmughal/openscamdefense-sdk
```

*(From source checkout: `python -m venv --system-site-packages .venv` then `.\.venv\Scripts\python.exe -m pip install -e .`)*

### 2. Run CLI, MCP Server & `OpenScamBench`

```powershell
openscamdefense analyze-text "URGENT: Your bank account is suspended. Verify at http://93.184.216.34/login"
openscamdefense analyze-url "https://paypa1-security-verify.xyz/signin"
openscamdefense countries list
openscamdefense recovery --scenario shared_otp --country US
openscamdefense hardware-profile
openscamdefense models list
openscamdefense benchmark --dataset benchmarks/datasets/hard_negatives_and_multilingual_v4.jsonl
openscamdefense mcp-serve
```

### 3. Start Local REST API & Accessible Web PWA

```powershell
openscamdefense serve --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs run at `http://127.0.0.1:8000/docs`. In another terminal for the React UI:

```powershell
cd web
npm install
npm run dev
```

## Observed `OpenScamBench` Synthetic Results

- **`synthetic_eval_v1.jsonl` (64 samples — 44 scam, 20 legitimate):** `RuleOnlyProvider` & `LocalStatisticalProvider` achieved `Accuracy: 1.0000`, `F1: 1.0000`, `FPR: 0.0000`; `ONNXProvider` (both FP32 & INT8) achieved `Accuracy: 0.9844`, `F1: 0.9888`, `FPR: 0.0500`, `ECE: 0.1458`, `Brier: 0.0406` ([model_comparison.md](benchmarks/results/model_comparison.md)).
- **`synthetic_eval_v2.jsonl` (40 multimodal & 10-language samples — text, URL, `.eml`, QR):** All four local providers achieved `Accuracy: 1.0000`, `F1: 1.0000`, `FPR: 0.0000` ([model_comparison.md](benchmarks/results/model_comparison.md)).
- **`synthetic_eval_v3.jsonl` (24 stress samples — CJK/Turkish/Vietnamese, audio voicemails, BEC, adversarial):** `Accuracy: 1.0000`, `Precision: 1.0000`, `Recall: 1.0000`, `F1: 1.0000`, `Legitimate FPR: 0.0000` ([latest_report_v3.md](benchmarks/results/latest_report_v3.md)).
- **`hard_negatives_and_multilingual_v4.jsonl` (43 samples — 20 language/script tags + sanitized hard negatives):** Rules-only baseline achieved `Accuracy: 1.0000`, `F1: 1.0000`, `PR-AUC: 1.0000`, `Brier: 0.0706`, `ECE: 0.1746`, `Legitimate FPR: 0.0000`, `Mean Latency: 0.22 ms` ([LEADERBOARD.md](benchmarks/results/LEADERBOARD.md), [LANGUAGE_CAPABILITIES.md](docs/LANGUAGE_CAPABILITIES.md)).

*Note:* All four suites measure coverage on labeled synthetic and sanitized hard-negative fixtures—not real-world population accuracy.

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
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) — Phase 6–10 `v1.0.0` verification status
- [PROJECT_STATUS.md](PROJECT_STATUS.md) — Live component & release status
- [ROADMAP.md](ROADMAP.md) — Phases 1–10 roadmap
- [benchmarks/results/LEADERBOARD.md](benchmarks/results/LEADERBOARD.md) — Reproducible `OpenScamBench` v1–v4 leaderboard
- [docs/LANGUAGE_CAPABILITIES.md](docs/LANGUAGE_CAPABILITIES.md) — Measured per-language & script capabilities
- [docs/COUNTRY_PACK_GUIDE.md](docs/COUNTRY_PACK_GUIDE.md) — Contributing regional country packs
- [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) — Writing custom `BaseDetector` plugins & architecture reference
- [docs/MODEL_INTEGRATION_GUIDE.md](docs/MODEL_INTEGRATION_GUIDE.md) — Integrating local AI models safely
- [docs/DATASET_CONTRIBUTION_GUIDE.md](docs/DATASET_CONTRIBUTION_GUIDE.md) — Privacy-safe dataset contribution rules
- [docs/RESEARCHER_CALL.md](docs/RESEARCHER_CALL.md) — Call for cybersecurity researchers & outreach templates ([Discussions #11](https://github.com/qmmughal/OpenScamDefense/discussions/11))
- [docs/STORE_SUBMISSION_KIT.md](docs/STORE_SUBMISSION_KIT.md) — Chrome, Edge & Firefox extension store submission kit (`v1.0.0`)
- [docs/DISTRIBUTION_KIT.md](docs/DISTRIBUTION_KIT.md) — YouTube, MCP directory, Awesome list & `Show HN` kit
- [docs/articles/devto-openscamdefense-v1.md](docs/articles/devto-openscamdefense-v1.md) — Dev.to technical launch article
- [RESEARCH.md](RESEARCH.md) — Competitive, dataset, model & standards research
- [COMPETITORS.md](COMPETITORS.md) — Feature & privacy comparison matrix
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design & monorepo structure
- [SECURITY.md](SECURITY.md) — Threat model, defensive controls & vulnerability disclosure
- [PRIVACY.md](PRIVACY.md) — Privacy-by-design commitments

## License

Original source code is licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for dependencies, datasets, and model license tracking.

# OpenScamDefense

**Local-first, explainable, privacy-preserving open-source defense against digital scams, phishing, financial fraud, impersonation, and social engineering.**

> [!IMPORTANT]
> **Safety & Limitations Notice:** OpenScamDefense is a defensive risk-assessment tool. A **LOW** risk assessment is **never** a guarantee of safety, and numeric risk scores (`0–100`) are uncalibrated heuristic indices—not calibrated probabilities. Always verify unexpected requests through an official channel you look up independently.

## Implemented Capabilities (Milestones 1–4)

- **Core Offline Detection Engine:** Text scam detection (11+ scam categories + prompt-injection & obfuscation checks), strictly zero-network URL/homograph/typosquatting analysis, RFC 5322 `.eml` email header & HTML anchor mismatch detection, OpenCV QR payload extraction + real local ONNX OCR (`RapidOCRBackend` via `rapidocr-onnxruntime`), and voice-scam transcript + WAV acoustic heuristic inspection.
- **Multilingual & Local ML:** 10-language scam cues (`en`, `es`, `fr`, `de`, `pt`, `ar`, `ur`, `hi`, `id`, `ru`), localized safety notices, CPU-only Naive Bayes (`LocalStatisticalProvider`), and a verified 0.5 MB neural ONNX classifier (`osd_text_mlp_v1.onnx`) alongside `ModelRegistry` (`trust_remote_code=False`, SHA-256 verification).
- **Developer & Browser Ecosystem:** FastAPI REST backend (`/docs`), Click/Rich CLI (`openscamdefense`), accessible React + TypeScript PWA (`web/`, verified with Playwright headless Chrome E2E), Python SDK (`sdk/python/`), zero-dependency TypeScript SDK (`sdk/typescript/`), Chrome/Edge MV3 & Firefox extensions (`browser-extension/`), and Hugging Face Space & dataset validator (`datasets/validate_dataset.py`).
- **Threat Intelligence & Enterprise:** STIX 2.1 bundles, read-only TAXII 2.1 endpoints (`/taxii2/`), MISP Event exchange, HMAC-SHA256 & Ed25519 asymmetric indicator signing, token-authenticated & quorum-moderated community anti-poisoning store (`core/community.py`), SIEM CEF/JSON exporter (`examples/enterprise/siem_cef_exporter.py`), and optional PostgreSQL store (`core/storage_postgres.py`).

## 5-Minute Quickstart

### 1. Install Python Backend & CLI

```powershell
python -m venv --system-site-packages .venv
.\.venv\Scripts\python.exe -m pip install -e . --no-build-isolation --no-deps
```

### 2. Run CLI & Benchmarks

```powershell
.\.venv\Scripts\openscamdefense.exe analyze-text "URGENT: Your bank account is suspended. Verify at http://93.184.216.34/login"
.\.venv\Scripts\openscamdefense.exe analyze-url "https://paypa1-security-verify.xyz/signin"
.\.venv\Scripts\openscamdefense.exe models list
.\.venv\Scripts\openscamdefense.exe benchmark --dataset benchmarks/datasets/synthetic_eval_v2.jsonl
```

### 3. Start Local REST API & Web PWA

```powershell
.\.venv\Scripts\openscamdefense.exe serve --host 127.0.0.1 --port 8000
```

In another terminal:

```powershell
cd web
npm install
npm run dev
```

## Observed `OpenScamBench` Synthetic Results

- **`synthetic_eval_v1.jsonl` (64 samples — 44 scam, 20 legitimate):** `RuleOnlyProvider` & `LocalStatisticalProvider` achieved `Accuracy: 1.0000`, `F1: 1.0000`, `FPR: 0.0000`; `ONNXProvider` (`osd_text_mlp_v1.onnx`) achieved `Accuracy: 0.9844`, `F1: 0.9888`, `FPR: 0.0500` ([model_comparison.md](benchmarks/results/model_comparison.md)).
- **`synthetic_eval_v2.jsonl` (40 multimodal & 10-language samples — text, URL, `.eml`, QR):** All three local providers achieved `Accuracy: 1.0000`, `F1: 1.0000`, `FPR: 0.0000` ([latest_report_v2.md](benchmarks/results/latest_report_v2.md)).

*Note:* Both synthetic suites measure baseline coverage across known authored patterns and hard-negative legitimate messages; real-world unseen scam distributions will exhibit lower recall, and raw audio transcription, neural Hugging Face transformer weights, and PostgreSQL drivers remain optional host dependencies.

## Documentation

- [RESEARCH.md](RESEARCH.md) — Competitive, dataset, model & standards research
- [COMPETITORS.md](COMPETITORS.md) — Feature & privacy comparison matrix
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design & monorepo structure
- [SECURITY.md](SECURITY.md) — Threat model, defensive controls & vulnerability disclosure
- [PRIVACY.md](PRIVACY.md) — Privacy-by-design commitments
- [ROADMAP.md](ROADMAP.md) — Milestones 1–4
- [PROJECT_STATUS.md](PROJECT_STATUS.md) — Live component & verification status
- [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) — Writing custom `BaseDetector` plugins

## License

Original source code is licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for dependencies, datasets, and model license tracking.

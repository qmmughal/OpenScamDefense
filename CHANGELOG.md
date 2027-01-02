# Changelog

## [1.0.2] - 2027-01-02 (0.30% URL FPR, Real-World SMS Benchmark & Accessibility)

### Added
- **Reproducible Real-World SMS Benchmark (`benchmarks/real_world_text_eval.py`)**: Evaluates strictly offline providers on 5,574 real messages from the UCI SMS Spam Collection (`4,827` ham + `747` spam), publishing honest results in `benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md` (`0.00%` benign FPR, `100%` precision, `50.0%` recall on prize/cash-award scams, `11.65%` overall recall on legacy commercial SMS spam, `0.69 ms/msg`) with zero raw SMS leakage and unit tests in `tests/test_real_world_text_eval.py`.
- **Prize / Cash-Award Claim Scam Patterns**: Expanded `social_engineering_urgency_prize` in `rules/common/core_text_rules.json` (and recompiled canonical JS bundles) to catch common prize/cash-award claim lures with `0 / 4,827` false positives on real ham SMS.
- **Accessible Keyboard Navigation for React Web PWA Tabs (`web/src/App.tsx`, #15 by `@sarthakshetty94`)**: Added ARIA roving `tabIndex`, wrapping `ArrowLeft`/`ArrowRight`, `Home`/`End`, stable tab `id`s, `aria-controls="main-content"`, and focusable `<main id="main-content" tabIndex={-1}>` for the skip link.
- **Hugging Face Space Auto-Sync Workflow (`.github/workflows/sync-hf-space.yml`)**: Automatically syncs `huggingface/space-static/` to the live Hugging Face Space on pushes to `main` when `HF_TOKEN` is configured.

### Fixed
- **High-Entropy URL False Positives (`detectors/url_analyzer.py`)**: Replaced naive Shannon-entropy threshold with `_is_randomized_domain_label()` (requiring digit-mixing, low vowel density, long consonant clusters, or extreme entropy `>= 4.15`), cutting Tranco Top 2,000 `MODERATE+` FPR from `1.00%` to `0.50%` (`0.30%` excluding URL shorteners) and lifting combined precision across 4,229 live URLs to `98.83%`.

### Changed
- **Launch & Directory Kit (`docs/LAUNCH_POSTS.md`)**: Refreshed LinkedIn, Show HN, Reddit, X, and Awesome-list / MCP directory copy around the real-world URL & SMS benchmarks.

## [1.0.1] - 2026-12-22 (Real-World URL Benchmark, False-Positive Fixes & README Refresh)

### Added
- **Reproducible Real-World Offline URL Benchmark (`benchmarks/real_world_url_eval.py`)**: Evaluates strictly offline lexical URL detection (zero network calls, zero threat feeds loaded) against 4,300 live URLs from **OpenPhish** (300), **PhishTank** (2,000), and **Tranco Top 2,000** legitimate domains, publishing honest precision, recall, F1, PR-AUC, latency, PaaS failure-mode analysis, and remaining benign false positives in `benchmarks/results/REAL_WORLD_URL_BENCHMARK.md` without committing active phishing URLs.
- **"Hi Mum / New Number" Family Impersonation Detection (`family_emergency_new_number`)**: Detects lost/broken-phone new-number money requests across Python, browser extension, Hugging Face Space, and mobile runtimes, with negative guards for scam-awareness warnings and benign family texts.
- **Regression & Benchmark Test Suites (`tests/test_real_world_regressions.py`, `tests/test_real_world_url_eval.py`)**: Enforces zero-network benchmark execution, no live phishing URLs leaked into reports, official regional domain handling, and family impersonation coverage.

### Fixed
- **Official Regional & First-Party Brand Domains**: Added `official_domain_aliases` (e.g., `amazon.co.uk`, `amazon.de`, `google.co.uk`, `dhl.de`, `microsoftonline.com`, `google-analytics.com`, `github.io`) and closed ICANN brand gTLDs (`official_brand_tlds`: `.google`, `.microsoft`, `.apple`, `.amazon`, `.netflix`) across Python, JS, and mobile runtimes — cutting Tranco Top 2,000 `HIGH+` false-positive rate from `1.85%` to `0.10%` while keeping lookalikes like `amaz0n.co.uk` and `evil-paypal.github.io` flagged.
- **Verified `.gov` / `.mil` Typosquat Guard**: Prevented verified federal domains such as `usgs.gov` from firing fuzzy typosquat alerts against `.com` commercial brands (`usps.com`).
- **Offline PSL Multi-Label Suffixes**: Added missing standard multi-label ccTLDs (`com.hk`, `com.tw`, `co.kr`, `co.il`, `co.th`, `com.co`, etc.) in `rules/common/public_suffix_subset.json`.
- **Present-Tense Phishing & `URGENT:` Prefix**: Updated `phishing_credential_harvest` to match `"account is suspended"` and `social_engineering_urgency_prize` to match leading `"URGENT:"`.

### Changed
- **README & Repository Polish**: Rewrote `README.md` with a concise value proposition, cross-platform (`bash`) quickstart with sample CLI output, competitor comparison table, and upfront real-world benchmark numbers; moved internal planning/audit docs into `docs/project/` and `RESEARCH.md` / `COMPETITORS.md` into `docs/`; added a `★ Star on GitHub` link to the Hugging Face Space.

## [1.0.0] - 2026-12-20 (Phases 6–10 — Global Open-Source Scam Protection Platform)

### Added
- **Human Safety & Education (`core/family.py`, `core/recovery.py`, `core/education.py`)**: Family Protection Mode (large text, voice warning playback, voluntary helper summaries, zero hidden surveillance), Guided Scam Recovery Assistant across all 8 scenarios with country-specific verified reporting resources & anti-secret guard, and local-only scam awareness quiz tracks (`general`, `elderly`, `school`, `employee`).
- **Enterprise Fraud Protection & Multi-Tenant PostgreSQL (`core/enterprise.py`, `core/storage_postgres.py`)**: Multi-tenant organizations, SHA-256 supplier bank/IBAN baseline verifier (never auto-approves transfers), review queues, SSRF-guarded HMAC-SHA256 webhooks, `MultiTenantPostgresStore`, and live `postgres:16-alpine` CI job.
- **Unified Local AI Model Manager (`providers/model_manager.py`)**: Automatic CPU/RAM/disk/GPU/CUDA/runtime/STT hardware detection, `LITE` / `STANDARD` / `ADVANCED` operating profiles, explicit download consent, approved-license gate, `trust_remote_code=False`, and SHA-256 verification.
- **Accessible React Web Dashboard (`web/`)**: Added Conversation, Document, Threat Intel, Local Models, Family Mode, Recovery, Education, and Privacy/Settings views alongside Large Text, Dark Mode, High Contrast, RTL (`dir="rtl"`), offline badge, and neutral low-risk styling.
- **Contributor Documentation**: Added `docs/COUNTRY_PACK_GUIDE.md`, `docs/MODEL_INTEGRATION_GUIDE.md`, and `docs/DATASET_CONTRIBUTION_GUIDE.md`.
- **Phase 6–9 Highlights**: Hardened CI/CD, API auth/RBAC & encrypted SQLite, unified canonical `rules/` + offline PSL, multimodal conversation/voice/document/visual/specialized detection, `OpenScamIntel` Ed25519 federation & rollback protection, 13 country packs, 20 language/script tags, `OpenScamBench v1–v4`, `OpenScamGuard` 10-tool MCP server & LangGraph/SK adapters, opt-in real-time browser protection, mobile core, desktop core & Tauri v2 scaffold, and expanded Python/TS/Browser/`.NET 10` SDKs.

## [0.5.0] - 2026-12-17 (Phase 5 Quantized INT8, 14 Languages & UI Parity)

### Added
- Dynamic INT8 quantized ONNX artifact (`models/artifacts/osd_text_mlp_v1_int8.onnx`, 134 KB) and 10-bin ECE + Brier Score calibration comparison (`benchmarks/compare_providers.py`).
- 4 additional language packs (`zh`, `ja`, `tr`, `vi` — 14 languages total), BEC wire-transfer change detection, and `OpenScamBench v3` (`benchmarks/datasets/synthetic_eval_v3.jsonl`).
- Web UI `Call / Voicemail` tab and `Local Engine & Models Status` panel, verified across 5 headless Chrome Playwright E2E flows.
- Browser extension shield icons (`16x16`, `48x48`, `128x128` PNG), `"short_name": "ScamDefense"`, store screenshot, and updated `.zip` bundles.
- Static secret/policy hygiene scanner (`scripts/security_hygiene_check.py`), `.github/workflows/security.yml`, `.github/workflows/release.yml`, and `llms.txt` / Schema.org SEO+AEO+GEO metadata.

## [0.4.0] - 2026-12-16 (Milestone 4 Global Ecosystem & Enterprise)

### Added
- Real local screenshot OCR via `RapidOCRBackend` (`rapidocr-onnxruntime`) verified end-to-end on rendered PNGs without external `tesseract`.
- Compact local neural classifier `models/artifacts/osd_text_mlp_v1.onnx` trained on disjoint 50-sample `synthetic_train_v1.jsonl` with real CPU `ONNXProvider` inference and pinned SHA-256 verification, plus local-only `HFTransformersProvider` loading (`trust_remote_code=False`).
- Asymmetric Ed25519 indicator signing/verification (`protocol/signing.py`) and constant-time `X-OSD-Moderator-Token` authentication on community review/revoke routes (`api/app.py`).
- Offline PCM WAV acoustic signal heuristics (`detectors/audio_scam.py`), provider comparison benchmark (`benchmarks/compare_providers.py`), extension manifest permission tests, and headless Chrome Playwright E2E suite (`tests/e2e_web_playwright.py`).
- Read-only TAXII 2.1 discovery & STIX 2.1 collection endpoints (`api/taxii.py`), MISP Event exchange (`protocol/misp_exchange.py`), and HMAC-SHA256 indicator signing/verification (`protocol/signing.py`).
- Moderated community threat-intel store (`core/community.py`) with anti-PII validation, protected official-domain anti-poisoning guard, quorum=2 review workflow, and indicator revocation.
- Optional PostgreSQL store (`core/storage_postgres.py`) and SIEM CEF/JSON alert exporter (`examples/enterprise/siem_cef_exporter.py`).
- Voice/voicemail transcript scam detector and bounded WAV inspection (`detectors/audio_scam.py`).
- Mobile PWA manifest/service worker (`web/public/`) and Capacitor configuration (`mobile/`).

## [0.3.0] - 2026-12-16 (Milestone 3 Developer Adoption & Ecosystem)

### Added
- Python SDK (`sdk/python/` — `openscamdefense-sdk`) with sync, async, and embedded offline clients.
- Zero-dependency TypeScript SDK (`sdk/typescript/` — `@openscamdefense/sdk`).
- Minimal-permission Chrome/Edge MV3 & Firefox browser extension (`browser-extension/`) with zero browsing history collection.
- Hugging Face model cards, Gradio Space scaffold (`huggingface/space/`), and automated dataset PII/leakage validator (`datasets/validate_dataset.py`).
- Multimodal & 10-language `OpenScamBench v2` (`benchmarks/datasets/synthetic_eval_v2.jsonl`) and expanded CI workflow.

## [0.2.0] - 2026-12-16 (Milestone 2 Multimodal & Multilingual)

### Added
- Offline RFC 5322 / `.eml` parser and phishing detector (`detectors/email_analyzer.py`) checking `From`/`Reply-To`/`Return-Path` spoofing, SPF/DKIM/DMARC failures, disguised HTML anchors, forms, and dangerous attachments.
- Offline QR code extractor and bounded image validator (`detectors/qr_and_image.py`) using OpenCV + Pillow with pluggable `OCRBackend`.
- Expanded 10-language scam cues and localized safety guidance (`core/i18n.py`).
- Local CPU-only Naive Bayes statistical provider (`providers/local_statistical.py`) trained on disjoint `models/synthetic_train_v1.jsonl`.
- FastAPI endpoints (`/api/v1/analyze/email`, `/api/v1/analyze/image`, `/api/v1/models`), CLI commands (`analyze-email`, `analyze-image`, `models`), and Web UI Email + Screenshot/QR tabs.

## [0.1.0] - 2026-12-16 (Milestone 1 MVP)

### Added
- Phase 0 documentation: `RESEARCH.md`, `COMPETITORS.md`, `ARCHITECTURE.md`, `SECURITY.md`, `PRIVACY.md`, `ROADMAP.md`, `PROJECT_STATUS.md`, ADRs, and governance templates.
- Core modular detection pipeline (`core/`): Pydantic v2 schemas, input sanitization & privacy-preserving log redaction, diminishing-returns risk scoring with explicit uncertainty assessment, and opt-in SQLite history storage.
- `TextScamDetector`: deterministic & lexical analysis across phishing, financial fraud, employment scams, romance/pig-butchering, crypto fraud, fake shopping, government/bank/delivery impersonation, social engineering, prompt-injection detection, and obfuscation checks.
- `OfflineURLDetector`: strictly zero-network URL analysis for dangerous schemes, `@` userinfo deception, raw/private IP hosts, IDNA Punycode & Unicode confusable homoglyphs, edit-distance typosquatting, URL shorteners, and suspicious host/path cues.
- `providers/`: `BaseModelProvider`, `ModelRegistry` with SHA-256 verification and `trust_remote_code=False` enforcement, `RuleOnlyProvider` default, and optional adapters for Ollama, ONNX Runtime, and Hugging Face Transformers.
- `protocol/`: STIX 2.1 compatible `osd-intel/v1` schema with provenance, expiration, revocation, and strict anti-PII validation.
- `api/`: FastAPI REST backend with OpenAPI docs, sliding-window rate limiting, security headers, and export endpoints.
- `cli/`: Click + Rich CLI (`openscamdefense`).
- `web/`: Accessible React + TypeScript UI with larger-text toggle, plain-language guidance, and JSON/text export.
- `benchmarks/`: `OpenScamBench` runner and `synthetic_eval_v1.jsonl` privacy-safe evaluation suite.
- `deployment/`: Dockerfiles and `docker-compose.yml`.

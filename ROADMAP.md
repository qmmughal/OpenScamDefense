# OpenScamDefense Roadmap (`ROADMAP.md`)

## Milestone 1 — Working MVP (Current Release: `0.1.0`)

- [x] Phase 0 independent research, competitive analysis, architecture, security & privacy design
- [x] Modular monorepo & `openscamdefense` Python packaging
- [x] Core `DetectionPipeline`, `BaseDetector` interface, diminishing-returns risk scoring & uncertainty engine
- [x] `TextScamDetector` (phishing, financial, job, romance, crypto, fake shopping, impersonation, social engineering, prompt-injection & obfuscation defense, basic multilingual phrases)
- [x] `OfflineURLDetector` (zero-network checks, IDNA Punycode, homograph/confusables, typosquatting, raw/private IP, credential-in-URL, URL shorteners)
- [x] `BaseModelProvider` & `ModelRegistry` (`RuleOnlyProvider` default, SHA-256 verification, `trust_remote_code=False`, Ollama/ONNX/HF adapters)
- [x] Opt-in local `SQLiteAnalysisStore` with delete & wipe controls
- [x] FastAPI REST API + OpenAPI docs + rate limiting + security headers
- [x] Click + Rich CLI (`openscamdefense`)
- [x] Accessible React + TypeScript Web UI (plain-language explanations, larger-text toggle, JSON/text export, local history management)
- [x] STIX 2.1 compatible `osd-intel/v1` indicator schema & anti-PII validator
- [x] Docker deployment (`deployment/Dockerfile.api`, `Dockerfile.web`, `docker-compose.yml`)
- [x] `OpenScamBench` reproducible evaluation framework & synthetic dataset

## Milestone 2 — Multimodal Detection (Completed in `0.2.0`)

- [x] Email `.eml` / MIME header & SPF/DKIM/DMARC authentication artifact parser (offline: `detectors/email_analyzer.py`)
- [x] QR code extraction & payload analysis (`detectors/qr_and_image.py` using OpenCV offline)
- [x] Screenshot & image OCR pipeline with sandboxed image size/pixel bounds & pluggable `OCRBackend` (reports honest unavailability when `pytesseract`/`easyocr` are absent)
- [x] Local statistical Naive Bayes classifier (`providers/local_statistical.py`) + disjoint `models/synthetic_train_v1.jsonl` + verified model registry
- [x] Expanded multilingual rule packs (10 languages: EN, ES, FR, DE, PT, AR, UR, HI, ID, RU) + localized defensive tips (`core/i18n.py`)
- [x] Web UI Email & Screenshot/QR tabs, FastAPI multimodal routes, and CLI multimodal/model commands

## Milestone 3 — Developer Adoption & Ecosystem (Completed in `0.3.0`)

- [x] Standalone Python SDK (`sdk/python/` — `openscamdefense-sdk` sync, async & embedded clients)
- [x] Standalone TypeScript SDK (`sdk/typescript/` — `@openscamdefense/sdk` zero-dependency `fetch` client)
- [x] Chrome, Edge (MV3) & Firefox browser extensions (`browser-extension/` — minimal permissions, zero browsing history collection)
- [x] GitHub Actions CI covering Python tests, SDKs, dataset privacy validation, OpenScamBench v1 & v2, extension & Web UI (`.github/workflows/ci.yml`)
- [x] Hugging Face model cards, dataset governance validator, and Gradio Space scaffolding (`models/`, `datasets/`, `huggingface/space/`)
- [x] Reproducible multimodal `OpenScamBench v2` (`benchmarks/datasets/synthetic_eval_v2.jsonl`)

## Milestone 4 — Global Threat Intelligence Ecosystem (Completed in `0.4.0`)

- [x] Threat intelligence exchange: STIX 2.1 / TAXII 2.1 read-only endpoints (`api/taxii.py`), MISP Event exchange (`protocol/misp_exchange.py`), and HMAC-SHA256 & Ed25519 signing (`protocol/signing.py`)
- [x] Moderated community indicator workflow with anti-PII, protected-domain anti-poisoning guard, quorum=2 review, `X-OSD-Moderator-Token` auth, and revocation (`core/community.py`)
- [x] Optional PostgreSQL multi-user persistence adapter (`core/storage_postgres.py`) & SIEM CEF/JSON exporter (`examples/enterprise/siem_cef_exporter.py`)
- [x] Mobile companion PWA manifest/service worker (`web/public/`) & Capacitor scaffold (`mobile/`) + audio/voicemail transcript & acoustic analyzer (`detectors/audio_scam.py`)

## Phase 5 — Quantized INT8, 14-Language Stress Suite, UI Parity & Release Automation

- [x] Dynamic INT8 quantized ONNX artifact (`models/artifacts/osd_text_mlp_v1_int8.onnx`) + 10-bin ECE & Brier Score calibration comparison (`benchmarks/compare_providers.py`)
- [x] 14-language packs (added `zh`, `ja`, `tr`, `vi`) + BEC wire-change detection + `OpenScamBench v3` (`benchmarks/datasets/synthetic_eval_v3.jsonl`)
- [x] Full Web UI modality parity (`Call / Voicemail` tab + `Local Engine & Models Status` panel) verified across 5 Chrome E2E user flows
- [x] Browser extension shield icons (`16`/`48`/`128` PNG), `"short_name"`, and store promotional screenshot
- [x] Static secret-hygiene scanner (`scripts/security_hygiene_check.py`), security CI, and tag-triggered release workflow (`.github/workflows/release.yml`)
- [x] Live distributions published across GitHub (`qmmughal/OpenScamDefense`), PyPI (`openscamdefense`, `openscamdefense-sdk`), npm (`@qmmughal/openscamdefense-sdk`), and Hugging Face (`OpenScamDefense` Space, `openscamdefense-model`, `openscamdefense-datasets`)

## Phase 6–10 — Global Open-Source Platform (`v1.0.0` Ready Locally)

- [x] **Phase 6 (`v0.6.0`):** CI/CD matrix, Vite `^6.4.6`, Docker/Trivy hardening, CycloneDX SBOM, API auth/RBAC/Fernet SQLite, canonical `rules/` + offline PSL + Ed25519 rule signing, correlation-damped scoring & policy profiles
- [x] **Phase 7 (`v0.7.0`):** Conversation-level scam intelligence, voice/STT shield with consent gates, isolated PDF/DOCX/XLSX fraud parser, visual phishing fusion, and specialized fraud modules + EVM calldata inspector
- [x] **Phase 8 (`v0.8.0`):** `OpenScamIntel` federated Ed25519 threat intel with rollback protection & appeals, 13 country packs, 20 language/script tags, and `OpenScamBench v4` leaderboard (`PR-AUC`, `Brier`, `ECE`)
- [x] **Phase 9 (`v0.9.0`):** `OpenScamGuard` 10-tool MCP stdio server & LangGraph/SK adapters, opt-in browser real-time protection, mobile core, desktop core & Tauri v2 scaffold, and Python/TS/Browser/`.NET 10` SDKs
- [x] **Phase 10 (`v1.0.0`):** Family Protection Mode (zero surveillance), Guided Scam Recovery Assistant (8 scenarios), local Education quizzes, Enterprise supplier invoice verifier & multi-tenant PostgreSQL CI, Unified Local Model Manager (`LITE`/`STANDARD`/`ADVANCED`), accessible React dashboard (Large Text, Dark Mode, High Contrast, RTL, Voice Warnings), and contributor guides

## Post-`v1.0.0` (Next)

- [x] **Real-world URL benchmark:** Reproducible offline evaluator (`benchmarks/real_world_url_eval.py`) tested on 4,200+ live URLs from OpenPhish, PhishTank, and Tranco Top 2,000 (`benchmarks/results/REAL_WORLD_URL_BENCHMARK.md`).
- [x] **Real-world text/SMS benchmark:** Reproducible offline evaluator (`benchmarks/real_world_text_eval.py`) tested on 5,574 real messages from UCI SMS Spam Collection (`benchmarks/results/REAL_WORLD_TEXT_BENCHMARK.md`).
- [ ] **Real-world ML/ONNX classifier:** Train an open-license multilingual phishing/smishing ONNX model on real public corpora to beat the deterministic rules baseline on both real-world benchmarks.
- [ ] **Browser extension store releases:** Publish signed Chrome Web Store, Edge Add-ons, and Firefox AMO listings.
- [ ] **Expanded regional country packs & hard negatives:** Community-contributed regional scam patterns (PH, MY, SG, and more) and sanitized real-world false-positive/false-negative regression samples.

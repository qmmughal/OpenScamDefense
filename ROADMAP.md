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

## Milestone 4 — Global Threat Intelligence Ecosystem (Planned)

- [ ] Federated STIX 2.1 / TAXII 2.1 & MISP connector services
- [ ] Moderated community indicator submission workflow with cryptographic signing, quorum review & anti-poisoning defenses
- [ ] Optional PostgreSQL multi-user persistence adapter
- [ ] Mobile companion apps & audio/deepfake scam risk indicators (opt-in local processing)

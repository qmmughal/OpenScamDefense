# Changelog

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

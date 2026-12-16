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

## Milestone 2 — Multimodal Detection (Planned)

- [ ] Email `.eml` / MIME header & SPF/DKIM/DMARC authentication artifact parser (offline)
- [ ] QR code extraction & payload analysis (`opencv` / `pyzbar`)
- [ ] Screenshot & image OCR pipeline with sandboxed image size/pixel bounds
- [ ] Optional local quantized ONNX & Hugging Face models (verified checksums, benchmarked CPU latency)
- [ ] Expanded multilingual rule packs and cross-lingual classifier evaluation
- [ ] Optional local Ollama provider end-to-end integration tests

## Milestone 3 — Developer Adoption & Ecosystem (Planned)

- [ ] Standalone PyPI `openscamdefense-sdk` and npm `@openscamdefense/sdk` packages
- [ ] Chrome / Edge (Manifest V3) and Firefox browser extensions (minimal permissions, no browsing history collection)
- [ ] Hugging Face ecosystem repositories (model cards, quantized variants, synthetic/privacy-reviewed datasets, interactive demo Space)
- [ ] Extended `OpenScamBench` multilingual and adversarial stress suites

## Milestone 4 — Global Threat Intelligence Ecosystem (Planned)

- [ ] Federated STIX 2.1 / TAXII 2.1 & MISP connector services
- [ ] Moderated community indicator submission workflow with cryptographic signing, quorum review & anti-poisoning defenses
- [ ] Optional PostgreSQL multi-user persistence adapter
- [ ] Mobile companion apps & audio/deepfake scam risk indicators (opt-in local processing)

# Project Status (`PROJECT_STATUS.md`)

Tracks component readiness transparently per execution rules. All Milestones 1–4 components were verified locally (`59` Python unit/integration tests passed; dataset validator `0` errors; OpenScamBench v1 & v2 passed; TypeScript SDK & browser extension `node --test` suites passed; React TypeScript check & Vite build succeeded; live FastAPI server probe succeeded).

| Component | Design | Code | Tests Written | Tests Executed | Docs Updated | Remaining Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0 Research & Governance** | Done | N/A | N/A | N/A | Done | Package namespaces not yet published to PyPI/npm. |
| **Core Models, Security & Scoring** | Done | Done | Done | Done | Done | Heuristic scores are uncalibrated indices, not probabilities. |
| **SQLite & PostgreSQL Persistence** | Done | Done | Done | Done | Done | PostgreSQL adapter requires optional `psycopg` driver; tested via fake connection contract. |
| **TextScamDetector & i18n** | Done | Done | Done | Done | Done | 10-language rule baseline; nuanced idioms require future neural models. |
| **OfflineURLDetector** | Done | Done | Done | Done | Done | Strictly offline: cannot inspect live WHOIS, domain age, or page HTML. |
| **EmailDetector (`detectors/email_analyzer.py`)** | Done | Done | Done | Done | Done | Inspects RFC 5322 headers, HTML anchors, and attachment filenames offline; does not unpack archive payloads. |
| **QR & Image Analyzer (`detectors/qr_and_image.py`)** | Done | Done | Done | Done | Done | Offline OpenCV QR decode verified; screenshot OCR requires optional `pytesseract` or `easyocr` installed locally. |
| **Audio Scam Analyzer (`detectors/audio_scam.py`)** | Done | Done | Done | Done | Done | Inspects transcripts & WAV bounds; raw audio transcription requires optional local STT backend. |
| **Model Provider Registry** | Done | Done | Done | Done | Done | Includes `RuleOnlyProvider` + `LocalStatisticalProvider`; ONNX/HF neural weights remain optional opt-in downloads. |
| **TAXII 2.1, MISP & Signing (`protocol/`, `api/taxii.py`)** | Done | Done | Done | Done | Done | Read-only TAXII 2.1 feed + HMAC-SHA256 signing; asymmetric Ed25519 key distribution deferred to hosted deployment. |
| **Community Anti-Poisoning (`core/community.py`)** | Done | Done | Done | Done | Done | Enforces anti-PII, protected-domain guard, and quorum=2; production requires authenticated moderator identity provider. |
| **FastAPI Backend, CLI & Web PWA** | Done | Done | Done | Done | Done | In-memory rate limiter is per-process; Capacitor mobile wrapper requires Android/iOS SDK toolchain to compile native binaries. |
| **Python & TypeScript SDKs (`sdk/`)** | Done | Done | Done | Done | Done | Tested locally via ASGI/TestClient & mocked fetch; not yet published to PyPI/npm. |
| **Browser Extension (`browser-extension/`)** | Done | Done | Done | Done | Done | Analyzer unit-tested via `node --test`; manual unpacked loading in Chrome/Edge/Firefox required. |
| **HF & Dataset Governance (`models/`, `datasets/`, `huggingface/`)** | Done | Done | Done | Done | Done | Privacy/leakage validator & Space scaffold ready; not auto-uploaded to Hugging Face Hub. |
| **OpenScamBench (`benchmarks/`)** | Done | Done | Done | Done | Done | Synthetic `v1` (64) & multimodal `v2` (40) suites measure known-pattern baseline, not wild unseen generalization. |
| **Docker Deployment (`deployment/`)** | Done | Done | Config written | Not run (daemon config restricted) | Done | Container build not executed locally due to Docker config permission error in environment. |

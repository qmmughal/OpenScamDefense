# Project Status (`PROJECT_STATUS.md`)

Tracks component readiness transparently per execution rules. All local capabilities were verified after final code edits (`63` Python unit/integration tests, real `rapidocr_onnxruntime` screenshot OCR, real CPU `onnxruntime` neural inference, Ed25519 signing + authenticated moderation, `datasets/validate_dataset.py`, `OpenScamBench` v1/v2 & provider comparison, TypeScript SDK & browser extension `node --test` suites, React TypeScript/Vite build, and Playwright real headless Chrome E2E across 4 user flows).

| Component | Design | Code | Tests Written | Tests Executed | Docs Updated | Remaining Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0 Research & Governance** | Done | N/A | N/A | N/A | Done | Package namespaces not yet published to PyPI/npm. |
| **Core Models, Security & Scoring** | Done | Done | Done | Done | Done | Heuristic scores are uncalibrated indices, not probabilities. |
| **SQLite & PostgreSQL Persistence** | Done | Done | Done | Done | Done | PostgreSQL adapter requires optional `psycopg` driver; tested via fake connection contract. |
| **TextScamDetector & i18n** | Done | Done | Done | Done | Done | 10-language rule baseline; nuanced idioms require future neural models. |
| **OfflineURLDetector** | Done | Done | Done | Done | Done | Strictly offline: cannot inspect live WHOIS, domain age, or page HTML. |
| **EmailDetector (`detectors/email_analyzer.py`)** | Done | Done | Done | Done | Done | Inspects RFC 5322 headers, HTML anchors, and attachment filenames offline; does not unpack archive payloads. |
| **QR & Screenshot OCR (`detectors/qr_and_image.py`)** | Done | Done | Done | Done | Done | Real offline OpenCV QR + `rapidocr_onnxruntime` OCR verified end-to-end on rendered PNGs. |
| **Audio Scam & Acoustics (`detectors/audio_scam.py`)** | Done | Done | Done | Done | Done | Inspects transcripts, WAV bounds, and PCM acoustic anomalies (advisory only); raw audio transcription requires optional local STT backend. |
| **Model Registry & Providers (`providers/`)** | Done | Done | Done | Done | Done | Bundled `RuleOnlyProvider`, `LocalStatisticalProvider`, and `ONNXProvider` (`osd_text_mlp_v1.onnx`, SHA-256 verified); `HFTransformersProvider` enforces `local_files_only=True, trust_remote_code=False` (tested via mock; weights not bundled). |
| **TAXII 2.1, MISP & Signing (`protocol/`, `api/taxii.py`)** | Done | Done | Done | Done | Done | Read-only TAXII 2.1 feed + HMAC-SHA256 & Ed25519 asymmetric signing (`cryptography`). |
| **Community Moderation (`core/community.py`, `api/app.py`)** | Done | Done | Done | Done | Done | Enforces anti-PII, protected-domain guard, quorum=2, and `X-OSD-Moderator-Token` auth (`401`/`503`). |
| **FastAPI Backend, CLI & Web PWA** | Done | Done | Done | Done | Done | Verified end-to-end in headless Chrome via Playwright (`tests/e2e_web_playwright.py`); Capacitor native Android/iOS binaries require native SDK toolchains. |
| **Python & TypeScript SDKs (`sdk/`)** | Done | Done | Done | Done | Done | Tested locally via ASGI/TestClient & mocked fetch; not yet published to PyPI/npm. |
| **Browser Extension (`browser-extension/`)** | Done | Done | Done | Done | Done | Analyzer + minimal-permission manifest tests pass via `node --test`; manual unpacked loading required until store publishing. |
| **HF & Dataset Governance (`models/`, `datasets/`, `huggingface/`)** | Done | Done | Done | Done | Done | Privacy/leakage validator & Space scaffold ready; not auto-uploaded to Hugging Face Hub. |
| **OpenScamBench (`benchmarks/`)** | Done | Done | Done | Done | Done | Synthetic `v1` (64), `v2` (40), and provider comparison verified; measures known-pattern baseline, not wild unseen generalization. |
| **Docker Deployment (`deployment/`)** | Done | Done | YAML valid | Not run (host Docker config denied) | Done | Container build not executed locally due to `.docker\config.json` Access Denied in environment. |

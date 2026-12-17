# Project Status (`PROJECT_STATUS.md`)

Tracks component readiness transparently per execution rules. All local and published capabilities across Milestones 1–4 and Phase 5 were verified locally (`65` Python unit/integration tests, real `rapidocr_onnxruntime` screenshot OCR, FP32 & INT8 CPU `onnxruntime` neural inference, Ed25519 signing + authenticated moderation, `scripts/security_hygiene_check.py`, `datasets/validate_dataset.py`, `OpenScamBench` v1/v2/v3 + calibration comparison, TypeScript SDK & browser extension & static HF Space `node --test` suites, React TypeScript/Vite build, and Playwright real headless Chrome E2E across 5 user flows).

| Component | Design | Code | Tests Written | Tests Executed | Docs Updated | Remaining Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0 Research & Governance** | Done | N/A | N/A | N/A | Done | All original source code Apache-2.0; dependencies tracked in `THIRD_PARTY_LICENSES.md`. |
| **Core Models, Security & Scoring** | Done | Done | Done | Done | Done | Heuristic scores are uncalibrated indices (ECE/Brier measured in `model_comparison.md`), not calibrated probabilities. |
| **SQLite & PostgreSQL Persistence** | Done | Done | Done | Done | Done | PostgreSQL adapter requires optional `psycopg` driver; tested via fake connection contract. |
| **TextScamDetector & i18n** | Done | Done | Done | Done | Done | 14-language rule baseline (`en`, `es`, `fr`, `de`, `pt`, `ar`, `ur`, `hi`, `id`, `ru`, `zh`, `ja`, `tr`, `vi`); nuanced idioms require larger neural models. |
| **OfflineURLDetector** | Done | Done | Done | Done | Done | Strictly offline: cannot inspect live WHOIS, domain age, or page HTML. |
| **EmailDetector (`detectors/email_analyzer.py`)** | Done | Done | Done | Done | Done | Inspects RFC 5322 headers, HTML anchors, and attachment filenames offline; does not unpack archive payloads. |
| **QR & Screenshot OCR (`detectors/qr_and_image.py`)** | Done | Done | Done | Done | Done | Real offline OpenCV QR + `rapidocr_onnxruntime` OCR verified end-to-end on rendered PNGs. |
| **Audio Scam & Acoustics (`detectors/audio_scam.py`)** | Done | Done | Done | Done | Done | Inspects transcripts, WAV bounds, and PCM acoustic anomalies (advisory only); raw audio transcription requires optional local STT backend. |
| **Model Registry & Providers (`providers/`)** | Done | Done | Done | Done | Done | Bundled `RuleOnlyProvider`, `LocalStatisticalProvider`, and `ONNXProvider` (`osd_text_mlp_v1.onnx` FP32 + `osd_text_mlp_v1_int8.onnx` INT8, SHA-256 verified); `HFTransformersProvider` enforces `local_files_only=True, trust_remote_code=False`. |
| **TAXII 2.1, MISP & Signing (`protocol/`, `api/taxii.py`)** | Done | Done | Done | Done | Done | Read-only TAXII 2.1 feed + HMAC-SHA256 & Ed25519 asymmetric signing (`cryptography`). |
| **Community Moderation (`core/community.py`, `api/app.py`)** | Done | Done | Done | Done | Done | Enforces anti-PII, protected-domain guard, quorum=2, and `X-OSD-Moderator-Token` auth (`401`/`503`). |
| **FastAPI Backend, CLI & Web PWA** | Done | Done | Done | Done | Done | Verified end-to-end in headless Chrome via Playwright (`5/5` flows); Capacitor native Android/iOS binaries require native SDK toolchains. |
| **Python & TypeScript SDKs (`sdk/`)** | Done | Done | Done | Done | Done | Published on PyPI (`openscamdefense`, `openscamdefense-sdk`) and npm (`@qmmughal/openscamdefense-sdk`). |
| **Browser Extension (`browser-extension/`)** | Done | Done | Done | Done | Done | Icons, manifests & analyzer tested via `node --test`; store zips ready in `release/extensions/` for developer web console submission. |
| **HF Hub & Dataset Governance** | Done | Done | Done | Done | Done | Static Space (`qmmughal/OpenScamDefense`), Model (`qmmughal/openscamdefense-model`), and Datasets (`qmmughal/openscamdefense-datasets`) published live; `validate_dataset.py` passes with 0 errors. |
| **OpenScamBench (`benchmarks/`)** | Done | Done | Done | Done | Done | Synthetic `v1` (64), `v2` (40), `v3` (24), and ECE/Brier provider comparison verified; measures synthetic baseline, not wild unseen generalization. |
| **Security & Release CI (`.github/workflows/`)** | Done | Done | Script run | Done | Done | Static secret scanner (`scripts/security_hygiene_check.py`) verified; `release.yml` builds & publishes on `v*` tags. |
| **Docker Deployment (`deployment/`)** | Done | Done | YAML valid | Not run (host Docker config denied) | Done | Container build not executed locally due to `.docker\config.json` Access Denied in environment. |

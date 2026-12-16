# Project Status (`PROJECT_STATUS.md`)

Tracks component readiness transparently per execution rules. All Milestone 1 MVP components below were tested locally after final code edits (`36` Python unit/integration tests passed; React TypeScript check & Vite build succeeded; live FastAPI server probe succeeded).

| Component | Design | Code | Tests Written | Tests Executed | Docs Updated | Remaining Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 0 Research & Governance** | Done | N/A | N/A | N/A | Done | Package namespaces not yet registered on PyPI/npm. |
| **Core Models, Security & Scoring** | Done | Done | Done | Done | Done | Heuristic scores are uncalibrated indices, not probabilities. |
| **SQLite Persistence** | Done | Done | Done | Done | Done | Single-user local SQLite only; PostgreSQL deferred to M4. |
| **TextScamDetector** | Done | Done | Done | Done | Done | Rule-based baseline; limited non-English coverage outside EN/ES/FR/DE/transliterated cues. |
| **OfflineURLDetector** | Done | Done | Done | Done | Done | Strictly offline: cannot inspect live WHOIS, domain age, or page HTML. |
| **Model Provider Registry** | Done | Done | Done | Done | Done | Default is `RuleOnlyProvider`; pre-trained weights not bundled in MVP. |
| **Threat Intel Protocol (STIX 2.1)** | Done | Done | Done | Done | Done | Schema & STIX 2.1 exporter only; TAXII server deferred to M4. |
| **Email Parser (`detectors/email_analyzer.py`)** | Done | Done | Done | Done | Done | Inspects RFC 5322 headers, HTML anchors, and attachment filenames offline; does not unpack archive payloads. |
| **QR & Image Analyzer (`detectors/qr_and_image.py`)** | Done | Done | Done | Done | Done | Offline OpenCV QR decode verified; screenshot OCR requires optional `pytesseract` or `easyocr` installed locally. |
| **Multilingual & i18n (`core/i18n.py`)** | Done | Done | Done | Done | Done | 10-language high-signal rules + localized tips; nuanced idioms still require future ML models. |
| **Local Statistical ML (`providers/local_statistical.py`)** | Done | Done | Done | Done | Done | Lightweight Naive Bayes trained on disjoint synthetic fixtures; ONNX/HF neural weights remain optional M2/M3 downloads. |
| **FastAPI Backend (`api/`)** | Done | Done | Done | Done | Done | Includes text, URL, email, image/QR, and model-registry endpoints; per-process rate limiter. |
| **CLI (`cli/`)** | Done | Done | Done | Done | Done | Text & URL analysis in MVP; OCR/EML flags in M2. |
| **Web UI (`web/`)** | Done | Done | Typecheck + Build | Done | Done | Text & URL forms in MVP; screenshot upload & QR scan in M2; no automated browser E2E tests yet. |
| **OpenScamBench (`benchmarks/`)** | Done | Done | Done | Done | Done | Synthetic `v1` (64) & multimodal `v2` (40) suites verified; measures known-pattern baseline, not wild unseen generalization. |
| **Python & TypeScript SDKs (`sdk/`)** | Done | Done | Done | Done | Done | Tested locally via ASGI/TestClient & mocked fetch; not yet published to PyPI/npm. |
| **Browser Extension (`browser-extension/`)** | Done | Done | Done | Done | Done | Analyzer unit-tested via `node --test`; manual unpacked loading in Chrome/Edge/Firefox required. |
| **HF & Dataset Governance (`models/`, `datasets/`, `huggingface/`)** | Done | Done | Done | Done | Done | Privacy/leakage validator & Space scaffold ready; not auto-uploaded to Hugging Face Hub. |
| **Docker Deployment (`deployment/`)** | Done | Done | Config written | Not run (daemon config restricted) | Done | Container build not executed locally due to Docker config permission error in environment. |

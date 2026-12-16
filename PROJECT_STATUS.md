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
| **FastAPI Backend (`api/`)** | Done | Done | Done | Done | Done | In-memory rate limiter is per-process. |
| **CLI (`cli/`)** | Done | Done | Done | Done | Done | Text & URL analysis in MVP; OCR/EML flags in M2. |
| **Web UI (`web/`)** | Done | Done | Typecheck + Build | Done | Done | Text & URL forms in MVP; screenshot upload & QR scan in M2; no automated browser E2E tests yet. |
| **OpenScamBench (`benchmarks/`)** | Done | Done | Done | Done | Done | Synthetic `v1` evaluation suite (64 samples) measures baseline coverage on known patterns, not real-world generalization. |
| **Docker Deployment (`deployment/`)** | Done | Done | Config written | Not run (daemon config restricted) | Done | Container build not executed locally due to Docker config permission error in environment. |

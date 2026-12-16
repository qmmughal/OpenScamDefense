# Architecture (`ARCHITECTURE.md`)

## 1. Design Goals

OpenScamDefense is structured as a modular monorepo prioritizing:

- **Local-first, offline-capable baseline:** Zero external network calls required for core detection.
- **No premature microservices:** A clean Python core + FastAPI backend + React/TypeScript web UI + SQLite local persistence.
- **Strict untrusted-input boundary:** Input text, URLs, and future files/images are treated as hostile payloads.
- **Extensible detector & model provider seams:** New detectors (`BaseDetector`) and ML runtimes (`BaseModelProvider`) plug in cleanly without changing API or UI contracts.

---

## 2. Monorepo Directory Structure

```text
ai-scam-detector/
├── openscamdefense/       # Namespace bridge mapping monorepo modules cleanly
├── core/                  # Domain models, security guards, scoring, pipeline, SQLite store
├── detectors/             # BaseDetector ABC, TextScamDetector, OfflineURLDetector
├── providers/             # BaseModelProvider, ModelRegistry, RuleOnly, Ollama, ONNX, HF adapters
├── api/                   # FastAPI application, security middleware, rate limiting, REST routes
├── cli/                   # Click + Rich CLI (`openscamdefense`)
├── web/                   # Accessible React + TypeScript + Vite web application
├── protocol/              # Versioned `osd-intel/v1` schema, anti-PII validator, STIX 2.1 exporter
├── benchmarks/            # OpenScamBench runner, synthetic evaluation dataset, reproducible reports
├── tests/                 # Unit, integration, offline-proof, security, CLI, API & benchmark tests
├── docs/                  # Plugin guide & Architecture Decision Records (ADRs)
├── deployment/            # Dockerfiles, nginx config, docker-compose.yml
├── examples/              # Python & cURL integration examples
└── .github/               # Issue templates, PR template, CI workflow
```

*(Future directories planned in Milestones 2–4: `browser-extension/`, `sdk/python/`, `sdk/typescript/`, `models/`, `datasets/`, `mobile/`.)*

---

## 3. Detection Data Flow

```mermaid
flowchart LR
    U["User / Client (Web, CLI, REST)"] --> G["Security Guard (Length, Sanitization, Rate Limit)"]
    G --> P["DetectionPipeline"]
    P --> E["Safe URL Extractor (No Network Fetch)"]
    P --> TD["TextScamDetector"]
    E --> UD["OfflineURLDetector"]
    P -. optional .-> MP["BaseModelProvider (Default: RuleOnlyProvider)"]
    TD --> S["Scoring & Uncertainty Engine"]
    UD --> S
    MP -. advisory .-> S
    S --> R["Explainable AnalysisResult"]
    R -. opt-in only .-> DB["SQLiteAnalysisStore"]
```

---

## 4. Core Architectural Subsystems

### 4.1 Security & Untrusted-Data Boundary (`core/security.py`)

- Enforces strict input bounds (`MAX_TEXT_LENGTH = 50,000`, `MAX_URL_LENGTH = 2,048`, `MAX_EXTRACTED_URLS = 25`).
- Strips null bytes and dangerous control characters while preserving Unicode homoglyphs and zero-width characters so detectors can inspect obfuscation attempts.
- Wraps untrusted text in explicit isolation markers (`wrap_untrusted_content`) before any optional model prompt construction.
- Redacts emails, phone numbers, and long numeric identifiers (`redact_sensitive_text`) before logging.

### 4.2 Detector Interface (`detectors/base.py`)

Every detector implements:
- `name`: unique identifier
- `version`: semantic version string recorded in `AnalysisResult.detector_versions`
- `supported_inputs`: set of `InputType` values
- `analyze(context: AnalysisContext) -> DetectorResult`

### 4.3 Risk Aggregation & Uncertainty (`core/scoring.py`)

- Combines indicator weights using a bounded diminishing-returns noisy-OR formula:
  $$\text{base} = 100 \cdot \left(1 - \prod_{i}(1 - w_i)\right)$$
  plus a modest cross-signal corroboration bonus when independent text and URL detectors both identify threats.
- Maps scores to four categories: `low` (`< 25`), `moderate` (`25–54`), `high` (`55–79`), `critical` (`>= 80`). Never emits `"safe"`.
- Computes `UncertaintyAssessment` (`low`, `medium`, `high`) based on text length, non-Latin script coverage in rule-only mode, detector warnings, and indicator corroboration.
- Always states in `score_interpretation` and `limitations` that scores are **uncalibrated heuristic risk indices**, not calibrated probabilities.

### 4.4 AI Model Provider Abstraction (`providers/`)

- `RuleOnlyProvider` is active by default (zero model download, predictable CPU latency).
- `ModelRegistry` validates SHA-256 checksums, hardware/package compatibility, and enforces `trust_remote_code=False` across all adapters (`ONNXProvider`, `HFTransformersProvider`, `OllamaProvider`).

### 4.5 Persistence Seam (`core/storage.py`)

- MVP uses local `SQLiteAnalysisStore` with parameterized SQL queries.
- Saving is **opt-in** (`save_to_history=False` by default in API and web UI). Users can delete individual entries or wipe all history at any time.
- Future Milestone 4 multi-user deployments can implement the same repository methods over PostgreSQL.

---

## 5. MVP vs. Future Scope

- **Implemented in Milestone 1:** Text scam detection, offline URL & homograph/typosquat analysis, prompt-injection detection, explainable scoring & uncertainty, FastAPI REST API, Click/Rich CLI, accessible React/TS Web UI, opt-in SQLite history, STIX 2.1 export schema, Docker deployment, and `OpenScamBench` evaluation.
- **Deferred to Milestones 2–4:** Email MIME/header parsing, QR decoding, screenshot OCR, local ONNX/HF/Ollama model weights, browser extensions, standalone Python/TS SDK packages, and federated TAXII/MISP exchange.

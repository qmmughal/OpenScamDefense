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
├── core/                  # Domain models, auth/RBAC, Fernet storage, audit log, PSL domain parser, canonical rule engine, country packs, i18n (19+ langs), policy, scoring & pipeline
├── rules/                 # Canonical cross-platform JSON rule bundles, specialized modules, 13 country packs, PSL subset, JS compiler & golden fixtures
├── detectors/             # BaseDetector ABC, Text/URL/Email/QR/Audio, plus Phase 7 conversation/, document/, voice/, visual/ & specialized.py
├── intelligence/          # Phase 8 OpenScamIntel: LocalIntelDB, anti-PII/anti-poisoning, Ed25519 keyring federation, rollback protection, appeals, campaign clustering & feed parsers
├── integrations/          # Phase 9 OpenScamGuard AI Agent Security Gateway, 10-tool JSON-RPC 2.0 MCP stdio server, LangGraph & Semantic Kernel adapters
├── desktop/               # Phase 9 OpenScamDesktop core (manual opt-in clipboard scanner, drag-drop inspector, tray orchestrator) + Tauri v2 shell
├── mobile/                # Phase 9 Capacitor mobile engine (canonical offline rules, WebCrypto AES-GCM history, Android/iOS explicit share targets)
├── providers/             # BaseModelProvider, ModelRegistry, RuleOnly, LocalStatistical, Ollama, ONNX, HF, plus Phase 7 stt/ & audio/
├── api/                   # FastAPI application, streaming size cap, LRU rate limiting, auth/RBAC, TAXII, intel/countries & /api/v1/guard endpoints
├── cli/                   # Click + Rich CLI (`openscamdefense`) incl. `countries`, `leaderboard`, `intel-match`, `mcp-serve`
├── web/                   # Accessible React + TypeScript + Vite web application (PWA)
├── browser-extension/     # Chrome/Edge MV3 & Firefox extension with minimal default permissions + opt-in real-time phishing/link/form protection
├── sdk/                   # Python (`openscamdefense-sdk`), TypeScript/Browser JS (`@qmmughal/openscamdefense-sdk`), and `.NET 10` (`OpenScamDefense.Sdk`) SDKs
├── protocol/              # Versioned `osd-intel/v1` schema, anti-PII validator, STIX 2.1, MISP & Ed25519 signing
├── models/                # Disjoint synthetic training fixtures, model cards, FP32 & INT8 ONNX artifacts
├── datasets/              # Automated dataset PII & leakage validator
├── benchmarks/            # OpenScamBench v1/v2/v3/v4 runner, PR-AUC/Brier/ECE, PII redactor, split hygiene & reproducible leaderboard
├── huggingface/           # Hugging Face Static Space & Gradio app
├── scripts/               # Security hygiene check, language capability measurement, CycloneDX SBOM generator & wheel smoke tester
├── tests/                 # Unit, integration, offline-proof, security hardening, cross-platform & Playwright E2E tests
├── docs/                  # Plugin guide, measured language capabilities & Architecture Decision Records (ADRs)
├── deployment/            # Hardened Dockerfiles, nginx config, docker-compose.yml
├── examples/              # Python, cURL & enterprise SIEM CEF/JSON examples
└── .github/               # Issue templates, PR template, CI matrix, Security Gate & Release workflows
```

*(Updated through Phase 10 (`v1.0.0`): OpenScamFamily, OpenScamRecover, Education Platform, Enterprise supplier verification & MultiTenantPostgresStore, Unified LocalModelManager, and full accessible React dashboard.)*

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

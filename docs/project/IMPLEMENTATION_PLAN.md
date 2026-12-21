# OpenScamDefense Implementation Plan (`IMPLEMENTATION_PLAN.md`)

**Baseline:** `v0.5.0` → **Phase 6 Target:** `v0.6.0` → **Long-Term Target:** `v1.0.0`  
**Principles:** Apache-2.0, local-first, offline-capable, zero mandatory cloud/paid APIs, privacy by design, explainable outputs, cross-platform parity.

---

## Prioritized Dependency-Aware Roadmap (`v0.6.0` – `v1.0.0`)

### Phase 6 — Stability, Security & Architectural Hardening (`v0.6.0` — Active)

| Order | Workstream | Dependencies | Acceptance Criteria |
| :---: | :--- | :--- | :--- |
| **6.1** | Repository & CI Audit + Planning Docs | None | `TECHNICAL_AUDIT.md`, `IMPLEMENTATION_PLAN.md`, `IMPLEMENTATION_STATUS.md` created on isolated branch `phase-6-hardening`. |
| **6.2** | Fix Existing CI/CD Failures & Supply Chain | 6.1 | Core Python CI (`3.11`/`3.12`, Linux+Windows) passes cleanly; `[ml-onnx,ocr]` AI job enforces `OSD_REQUIRE_OPTIONAL_AI=1` with zero skipped AI tests; `web/` passes `npm audit --audit-level=high`; Dockerfiles + CycloneDX SBOM + wheel smoke test implemented and verified in CI. |
| **6.3** | Security & Privacy Hardening | 6.1 | `core/auth.py` (API keys, HS256/RS256/EdDSA JWT/OIDC, RBAC, tenant isolation with localhost anonymous default), `core/crypto_storage.py` (Fernet at-rest encryption + retention purge), `core/audit.py` (zero-PII audit events), streaming HTTP size limit, bounded LRU rate limiter, atomic `BEGIN IMMEDIATE` community moderation, ReDoS/path-traversal/header-injection guards, updated `SECURITY.md`. |
| **6.4** | Unified Cross-Platform Rule Engine & Domain Parser | 6.3 | Canonical `rules/` JSON schemas + bundles (`common/`, `languages/`, `brands/`, `payments/`, PSL subset) + Ed25519 rule bundle signing; `core/domain_parser.py` (offline PSL, IDNA, mixed-script confusable detection allowing benign IDNs like `münchen.de`, IPv4/IPv6 normalization); JS compiled bundle consumed by `browser-extension/` and `huggingface/space-static/`; golden cross-platform fixture tests pass in Python & Node. |
| **6.5** | Improved Risk & Uncertainty Engine | 6.4 | `core/policy.py` (`strict`/`balanced`/`permissive`, immutable critical non-suppression); evidence deduplication, correlated indicator damping (`0.65`), per-category scores, `insufficient_information`, `detector_availability`, crash-isolated `model_failures` propagation. |
| **6.6** | Phase 6 Security, Cross-Platform & Benchmark Verification | 6.2–6.5 | Zero regressions on 65 existing tests + new Phase 6 unit/security/golden/scoring tests + Chrome E2E (`5/5`) + `OpenScamBench v1/v2/v3` + wheel smoke test + SBOM generation. |

---

### Phase 7 — Intelligent Multimodal Scam Detection (`v0.7.0` — Planned Next)
- **7.1 Conversation-Level Scam Intelligence (`detectors/conversation/`):** WhatsApp/Telegram/SMS/email thread parsers, multi-turn grooming/coercion/isolation/payment-escalation detection, encrypted local timeline, permanent deletion.
- **7.2 Voice Scam & Deepfake Shield (`detectors/voice/`, `providers/stt/`, `providers/audio/`):** Optional local `faster-whisper`/`whisper.cpp` discovery with explicit download approval, timestamped multilingual transcripts, research-audited acoustic/deepfake risk advisories.
- **7.3 Document Fraud Analyzer (`detectors/document/`):** Isolated PDF/DOCX/XLSX parsers with resource caps extracting text, URLs, QRs, metadata, bank detail changes, and non-executing macro indicators.
- **7.4 Visual Phishing & Brand Impersonation:** Logo/UI phishing clues fused with OCR and text signals without fetching remote URLs by default.
- **7.5 Specialized Fraud Modules:** Recruitment/task scams, fake stores, wallet-draining/airdrops, BEC/invoice redirection, remote tech support, visa/government/loan/charity impersonation.

---

### Phase 8 — Global Intelligence & Research Ecosystem (`v0.8.0` — Planned)
- **8.1 OpenScamIntel (`intelligence/`):** Local threat DB, incremental STIX/TAXII/MISP delta sync, key rotation & rollback protection, opt-in OpenPhish/PhishTank/URLhaus feed adapters, atomic appeal & expiry policies.
- **8.2 OpenScamBench Scale-Up:** Curated lawful real-world + hard-negative + multilingual corpora (`2,000 -> 10,000 -> 50,000+` target), campaign/domain/temporal splits, PR-AUC, ECE, leaderboard.
- **8.3 Global Language & Country Packs (`rules/countries/`):** Country packs (PK, IN, US, UK, CA, AU, EU, SA, AE, TR, ID, Africa, LATAM) including Roman Urdu, Hinglish, Bengali, Punjabi, Persian, Swahili with measured capability reports.

---

### Phase 9 — Proactive Protection & Developer Ecosystem (`v0.9.0` — Planned)
- **9.1 OpenScamGuard (`integrations/mcp/`, `langgraph/`, `agent-gateway/`):** MCP server exposing `check_url`, `check_message`, `check_email`, `check_document`, `check_conversation`, `check_prompt_injection`, `check_payment_request`, `check_tool_action`, `verify_domain`, `explain_risk` with human-in-the-loop gates.
- **9.2 Real-Time Browser Protection:** Opt-in navigation interstitials, login-form & QR checks, site exceptions, strict minimal optional permissions.
- **9.3 Mobile & Desktop Apps:** Capacitor/native Android & iOS share targets + Tauri desktop tray/manual-clipboard inspector.
- **9.4 Developer SDKs:** Python, TypeScript, Browser JS, .NET NuGet SDKs with batching, timeouts, and cancellation.

---

### Phase 10 — Human Safety, Enterprise & Public `v1.0.0` Release (Planned)
- **10.1 Family & Elderly Protection Mode (`OpenScamFamily`):** Large text, high contrast, voice warning playback, voluntary help requests.
- **10.2 Scam Recovery Assistant (`OpenScamRecover`):** Scenario playbooks, verified regional reporting desks, evidence export.
- **10.3 Enterprise Fraud Protection:** Multi-tenant orgs, OIDC/SSO, real PostgreSQL CI integration tests, invoice supplier-bank change workflows, mail gateway hooks.
- **10.4 Unified Local AI Model Manager (`LITE` / `STANDARD` / `ADVANCED`):** Hardware probe, Ollama/llama.cpp/ONNX Web/HF/STT/vision discovery, checksum & license verification.
- **10.5 Scam Education Platform & Product Dashboard:** Phishing quizzes, multi-view accessible React console (desktop/mobile/RTL/dark/high-contrast), docs site & community templates.

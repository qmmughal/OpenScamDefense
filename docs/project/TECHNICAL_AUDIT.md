# OpenScamDefense Technical Audit (`TECHNICAL_AUDIT.md`)

**Audit Date:** 2026-12-17  
**Audited Baseline:** `v0.5.0` (commit `e9b524c` on `main`, branch `phase-6-hardening`)  
**Repository:** https://github.com/qmmughal/OpenScamDefense  
**License:** Apache-2.0

---

## 1. Live CI/CD & DevSecOps Findings

Observed directly from GitHub Actions runs on `v0.5.0` (`CI` run `49942525798`, `Security & Privacy Gate` run `49942525868`, `Release Packages` run `49942532695`) and local npm/Docker inspection:

| Area | Empirical Finding | Root Cause | Phase 6 Remediation |
| :--- | :--- | :--- | :--- |
| **Python CI (`test_onnx_and_hf.py`)** | Failed with `ModuleNotFoundError: No module named 'torch'` | Unconditional top-level `import torch` when running lightweight `pip install -e .` without `[ml-onnx,ml-hf]` extras | Lazy/conditional optional-AI guard (`OSD_REQUIRE_OPTIONAL_AI=1` enforces strict failure in full AI job; mock `torch` keeps `trust_remote_code=False` invariant verified in core CI) |
| **Python CI (`test_qr_and_image.py`)** | Failed with `AssertionError: False is not true` on `RapidOCRBackend.is_available()` | `rapidocr-onnxruntime` is an optional `[ocr]` extra omitted from default CI install | Dedicated `python-ai-integration` CI job installs `.[ml-onnx,ocr]` with `OSD_REQUIRE_OPTIONAL_AI=1`; lightweight CI skips cleanly without silencing security assertions |
| **Security CI (`web/` npm audit)** | `npm audit --audit-level=high` failed (`1 moderate, 1 critical`) | `vite <= 6.4.5` depends on vulnerable `esbuild <= 0.24.2` (`GHSA-67mh-4wv8-2f99`, CWE-346) | Upgrade `vite` and `@vitejs/plugin-react` in `web/package.json` + regenerate `web/package-lock.json` cleanly |
| **Automated Release (`release.yml`)** | Run `49942532695` failed on test step + zip script bug | Shared broken test imports AND single-line `ZipFile(..., 'w')` comprehension overwritten per file & missing Firefox `.zip` + `skip-existing` | Fix `release.yml` multi-line Chrome/Firefox zip builder, attach `SHA256SUMS.txt` & CycloneDX SBOM, add `skip-existing: true` |
| **Docker Deployment (`deployment/`)** | API/Web containers not verified in CI; local host Docker daemon stopped | `Dockerfile.api` missing `models/` & `rules/` copies + `libglib2.0-0`/`libgl1` for OpenCV on Debian slim; `Dockerfile.web` used `npm install` instead of `npm ci`; host `dockerDesktopLinuxEngine` offline | Fix both Dockerfiles, add `docker-build-and-smoke` + Trivy scan in Ubuntu GitHub Actions CI, document host daemon status honestly |
| **Packaging & SBOM** | No automated wheel install smoke test or CycloneDX SBOM | Wheel package-data for future `rules/` could drift undetected | Add `scripts/smoke_test_wheel.py`, `scripts/generate_sbom.py` (CycloneDX 1.5), and `rules/` package mapping in `pyproject.toml` & `MANIFEST.in` |

---

## 2. Security & Privacy Audit (`api/`, `core/`)

| Surface | Existing State (`v0.5.0`) | Risk / Gap | Phase 6 Hardening |
| :--- | :--- | :--- | :--- |
| **API Auth, RBAC & Tenant Isolation** | Open anonymous access on all routes except `X-OSD-Moderator-Token` on community review/revoke | Multi-user or network deployments cannot isolate user/tenant history or restrict export/deletion by role | Add `core/auth.py` (`Role`: `viewer`, `analyst`, `moderator`, `admin`; `X-OSD-API-Key` constant-time lookup; HS256/RS256/EdDSA Bearer JWT) with anonymous localhost default preserved when unconfigured |
| **Local History Confidentiality & Retention** | Plaintext JSON/previews in SQLite (`core/storage.py`); no automatic expiry | Sensitive analysis records remain unencrypted on disk indefinitely | Add `core/crypto_storage.py` (Fernet AEAD via `OSD_STORAGE_ENCRYPTION_KEY`), `owner_id`/`tenant_id` schema columns with automatic migration, and `purge_expired(retention_days)` |
| **Streaming Request Size Cap** | `await request.body()` buffered payload in memory before checking `len(body_bytes)` | Slow or oversized streaming uploads allocate memory up to buffer completion | Replace with streaming chunk accumulator (`api/app.py`) returning HTTP `413` immediately upon exceeding `MAX_JSON_BODY_BYTES` or `MAX_UPLOAD_BODY_BYTES` |
| **Rate Limiter Storage** | Unbounded `defaultdict(deque)` keyed by `client_ip` | High-cardinality client IPs can cause unbounded RAM growth | Replace with bounded `OrderedDict` LRU (`MAX_RATE_LIMIT_BUCKETS = 10_000`) + stale-window pruning |
| **Export Header & Path Traversal Guards** | `Content-Disposition` interpolated `analysis_id` directly; no shared root-containment helper | Malformed `analysis_id` or future file paths could risk header/path injection | Enforce `^osd_[0-9a-f]{16}$` via `validate_analysis_id()` and `safe_resolve_under_root()` in `core/security.py` |
| **ReDoS & Rule Safety** | Regex rules loaded statically without pattern complexity validation | Community/custom JSON rules could introduce catastrophic backtracking | Add `validate_regex_safety()` rejecting nested quantifiers (`(.+)+`, `(a*)*`, etc.) and lengths `> 1000` chars |
| **Community Moderation Concurrency** | `get()` followed by separate `UPDATE` in `CommunityReportStore.review()` | Concurrent requests could race duplicate-voter or quorum transitions | Wrap `review()` and `revoke()` inside explicit `BEGIN IMMEDIATE` atomic SQLite transactions |
| **Security Audit Trail** | Only stdout/exception logs; no structured audit stream | Hard to audit auth failures, rate limits, history deletions, and moderation actions safely | Add `core/audit.py` logging zero-PII JSON events with salted/hashed IP (`sha256[:12]`) and optional JSONL sink (`OSD_AUDIT_LOG_PATH`) |

---

## 3. Detection Engine, Domain Parsing & Scoring Audit

| Component | Existing State (`v0.5.0`) | Gap Identified | Phase 6 Improvement |
| :--- | :--- | :--- | :--- |
| **Rule Duplication** | Separate rule lists maintained manually in `detectors/text_scam.py`, `detectors/url_analyzer.py`, `browser-extension/src/local_analyzer.js`, and `huggingface/space-static/analyzer.js` | Drift between platforms (e.g., extension lacked BEC/multilingual/OTP guards) | Canonical JSON rule bundles in `rules/` (`schema/`, `common/`, `languages/`, `brands/`, `payments/`) + Ed25519 signing + generated JS bundle + golden cross-platform tests |
| **Domain / URL Parsing** | Hardcoded 2-part ccTLD list (`_extract_registrable_domain`), split JS `registrableDomain` ignoring multi-part suffixes like `.co.uk` | Multi-label public suffixes (`github.io`, `com.pk`, `co.uk`) and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) handled inconsistently; browser extension & Space flag benign IDNs (`münchen.de`) as high/critical risk | Unified `core/domain_parser.py` with offline curated Public Suffix List (`rules/common/public_suffix_subset.json`), IDNA normalization, IPv4/IPv6/hex normalization, and benign single-script IDN allowance |
| **Risk Scoring & Uncertainty** | `compute_risk_score()` treats all indicators independently; `EvidenceItem` can duplicate; no explicit `insufficient_information` or `model_failures` fields; uncaught `provider.predict()` errors crash pipeline | Stacked indicators in same category double-count weights; short/empty multimodal failures aren't explicitly flagged; optional provider crashes break analysis | Add `core/policy.py` (`strict`/`balanced`/`permissive`), evidence deduplication, correlated-indicator damping (`0.65`), per-category scores, `insufficient_information`, `detector_availability`, and crash-isolated `model_failures` propagation |

---

## 4. Open-Source Dependencies & Model Licenses Review

- **Core Source Code:** Apache-2.0 (`LICENSE`).
- **Python Runtime Stack:** FastAPI (`MIT`), Starlette (`BSD-3-Clause`), Pydantic (`MIT`), Uvicorn (`BSD-3-Clause`), Click (`BSD-3-Clause`), Rich (`MIT`), IDNA (`BSD-3-Clause`), psutil (`BSD-3-Clause`), httpx (`BSD-3-Clause`), NumPy (`BSD-3-Clause`), Pillow (`HPND`), OpenCV (`Apache-2.0`), cryptography (`Apache-2.0` / `BSD-3-Clause`). All permissive and Apache-2.0 compatible.
- **Optional AI / OCR:** ONNX Runtime (`MIT`), RapidOCR (`Apache-2.0`), PyTorch (`BSD-3-Clause`), Hugging Face Transformers (`Apache-2.0`). Wait-listed optional STT/Audio research for Phase 7: `faster-whisper` (`MIT`), `whisper.cpp` (`MIT`), Whisper models (`MIT`), AASIST / ASVspoof models (must verify commercial vs research-only licenses before bundling any checkpoint).
- **Datasets:** All bundled datasets (`synthetic_train_v1.jsonl`, `synthetic_eval_v1.jsonl`, `synthetic_eval_v2.jsonl`, `synthetic_eval_v3.jsonl`) are 100% synthetic Apache-2.0 artifacts with zero real victim PII.

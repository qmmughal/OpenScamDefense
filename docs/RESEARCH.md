# OpenScamDefense — Independent Research Report (Phase 0)

> **Date:** 2026-12-16  
> **Scope:** Independent competitive, licensing, dataset, model, and standards evaluation prior to implementing OpenScamDefense.

---

## 1. Project & Package Name Verification

Checks were conducted across GitHub, PyPI, and npm naming patterns for `"OpenScamDefense"` and `"openscamdefense"`.

- **Finding:** No exact existing project or package collision was observed for `OpenScamDefense` or `openscamdefense`.
- **Recommendation:** Reserve `openscamdefense` on PyPI, npm (for future TypeScript SDKs), and GitHub before the first public release, and use the single Python top-level namespace `openscamdefense` to avoid polluting environments with generic names like `core` or `api`.

---

## 2. Evaluation of Existing Open-Source Solutions

### 2.1 Email & Content Filtering Engines

1. **Apache SpamAssassin**
   - **License:** Apache License 2.0.
   - **Strengths:** Mature modular scoring framework, deterministic rules, DNSBL/URIBL checks, wide enterprise adoption.
   - **Limitations for Consumer & Modern Scam Defense:** Primarily built for mail-server (MTA) spam filtering rather than standalone SMS/messaging, social engineering explanations for ordinary users, or modern crypto/employment/romance scam taxonomies.

2. **Rspamd**
   - **License:** Apache License 2.0.
   - **Strengths:** High-performance C/Lua filtering engine with a dedicated Phishing Module comparing HTML link anchor domains against `href` targets.
   - **Limitations:** Server-oriented deployment model; lacks accessible consumer interfaces, multilingual social-engineering explanations, or multimodal screenshot/QR workflows out of the box.

### 2.2 Academic & Visual Phishing Systems

3. **Phishpedia (`lindsey98/Phishpedia`)**
   - **Focus:** Visual webpage phishing detection combining object detection and Siamese logo-brand matching (USENIX Security paper).
   - **Licensing Note:** Research/academic repository; downstream commercial integrators must inspect the upstream root `LICENSE` and brand-list constraints carefully before redistribution.
   - **Limitations:** Heavy deep-learning dependencies, assumes rendered webpage screenshots + brand reference kits, not suited as a lightweight offline-first text/URL baseline.

### 2.3 Web3 & Domain Enumeration Tools

4. **MetaMask `eth-phishing-detect` & Scam Sniffer `scam-database`**
   - **Focus:** Curated domain blocklists and Web3 wallet-drainer/signature heuristics.
   - **Limitations:** Narrowly specialized on cryptocurrency drainers and domain lists; does not generalize to employment scams, government impersonation SMS, romance/pig-butchering texts, or explainable risk assessments for non-technical users.

5. **`dnstwist`**
   - **Focus:** Python domain permutation and homoglyph/typosquatting enumeration.
   - **Relevance:** Demonstrates the value of Unicode confusable, IDNA Punycode, and edit-distance checks. OpenScamDefense adapts defensive offline equivalents directly on user-submitted URLs without performing active DNS probing or network requests.

### 2.4 Threat Intelligence Feeds

6. **URLhaus (abuse.ch)** — Malware payload distribution URLs (not general social engineering/credential phishing); automated/commercial usage subject to abuse.ch / Spamhaus terms of service.
7. **OpenPhish** — Automated phishing feed; free community/academic feeds restrict commercial use, and full database access requires paid commercial tiers (`pyopdb` client wrapper is open source, database requires a key).
8. **PhishTank** — Community-submitted phishing URL clearinghouse; subject to community submission quality and rate/API availability constraints.

---

## 3. Evaluation of Closed-Source Consumer Tools

| Tool | Model | Privacy & Architecture Tradeoffs | Functional Gaps |
| :--- | :--- | :--- | :--- |
| **Bitdefender Scamio** | Proprietary cloud chatbot | Closed-source; screenshots/messages are uploaded to vendor cloud infrastructure and may be used to improve AI models under vendor privacy terms. | Black-box judgment without auditable rules, reproducible benchmarks, or offline self-hosting. |
| **Norton Genie** | Proprietary cloud AI assistant | Closed-source; cloud-processed inputs; tied to vendor subscription tiers for broader platform protection. | Limited transparency into score calibration, language coverage gaps, no open SDK or self-hosted backend. |
| **ScamAdviser** | Proprietary domain trust scorer | Closed-source scoring algorithm; relies heavily on domain age, TLS metadata, and crowdsourced reviews. | Weak on raw text/SMS/email social engineering; aged compromised domains can evade domain-age heuristics. |

---

## 4. Reusable Open-Source Libraries, Models & Datasets

### 4.1 Core Runtime Libraries (Verified Compatible with Apache-2.0)

- **FastAPI** (MIT), **Pydantic v2** (MIT), **Uvicorn** (BSD-3-Clause), **Click** (BSD-3-Clause), **Rich** (MIT), **idna** (BSD-3-Clause), **psutil** (BSD-3-Clause), **React / TypeScript / Vite** (MIT).
- All core MVP dependencies use permissive MIT/BSD licenses compatible with **Apache License 2.0**.

### 4.2 Public Datasets & Models (License-Reviewed)

| Resource | Type | Size / Coverage | License | Independent Assessment |
| :--- | :--- | :--- | :--- | :--- |
| **`ealvaradob/phishing-dataset`** | Hugging Face dataset | Multi-modal texts, SMS, emails, URLs, HTML | **Apache-2.0** | Permissive; good future fine-tuning source once deduplicated against OpenScamBench. |
| **`ealvaradob/bert-finetuned-phishing`** | Hugging Face model | Fine-tuned BERT classifier | **Apache-2.0** | Permissive baseline candidate for Milestone 2 optional HF/ONNX integration; CPU latency & calibration must be benchmarked locally. |
| **`difraud/difraud`** | Hugging Face dataset | 95,854 samples across 7 deception domains (phishing, jobs, SMS, fake reviews, etc.) | **MIT** | Permissive; strong multi-domain coverage, though domain transfer and privacy review remain necessary. |
| **UCI SMS Spam Collection** | Academic corpus | 5,574 English SMS messages | **Academic / Mixed sub-corpora** | Useful for historical research reference, **not** bundled directly into Apache-2.0 commercial distributions without reviewing sub-corpus (e.g., NUS SMS Corpus) terms. |
| **SpamShield Dataset** | Multilingual dataset | ~149,000+ messages across 23 languages | **CC-BY-4.0** | Requires attribution; strong candidate for Milestone 2+ multilingual evaluation after leakage and PII checks. |

---

## 5. Threat Intelligence Standards Evaluation

- **STIX 2.1 (Structured Threat Information Expression):** Industry standard for modeling cyber threat indicators (`Indicator`, STIX Pattern Language, `Email Message` SCOs, `Campaign`, `Relationship`).
- **TAXII 2.1:** Standard HTTPS API transport for polling and sharing STIX collections.
- **MISP:** Widely deployed open-source threat-sharing platform with native STIX 2.1 import/export and rich phishing taxonomies.
- **Decision:** Do **not** invent an incompatible threat-intelligence island. OpenScamDefense defines a lightweight, privacy-enforcing envelope (`osd-intel/v1`) that **validates against PII leakage** and **exports directly to standard STIX 2.1 bundles**.

---

## 6. Genuine Technical Innovation & Measurable Differentiation

OpenScamDefense differentiates itself through verifiable engineering properties rather than marketing claims:

1. **Zero-Network Offline Baseline:** Performs structural URL analysis (IDNA Punycode, mixed-script homoglyphs, edit-distance typosquatting, raw/private IP detection, credential-in-URL `@` tricks) and multi-category text scam detection **with zero outbound network calls**, verifiable by socket-blocking tests.
2. **Explainable Multi-Signal Fusion + Explicit Uncertainty:** Instead of opaque single-score outputs or uncalibrated LLM percentages, combines diminishing-returns weighted indicators with explicit `UncertaintyAssessment` (`low` / `medium` / `high`), `score_interpretation` warning that scores are not calibrated probabilities, and mandatory `limitations`.
3. **Prompt-Injection & Obfuscation Hardening:** Treats all analyzed user text as untrusted data, detects embedded LLM override strings (e.g., `"ignore previous instructions"`) and zero-width/homoglyph evasion, and prevents injected text from suppressing deterministic high-risk indicators.
4. **Privacy by Design:** Zero mandatory telemetry, anonymous default use, opt-in local SQLite persistence with immediate single-record or full-history deletion, and PII redaction in logs and threat-intel exports.
5. **OpenScamBench Reproducibility:** Ships a synthetic, privacy-safe evaluation suite measuring precision, recall, F1, false-positive rate on hard-negative legitimate messages, adversarial recall, multilingual recall, latency, and RSS memory.

---
title: "Building OpenScamDefense v1.0.0: Local-First Scam Defense, Uncalibrated Honesty & a 10-Tool MCP Guard"
published: true
description: "Why we built an Apache-2.0, offline-capable scam and phishing defense platform with zero cloud uploads, canonical cross-platform rules, and an AI agent MCP security gateway."
tags: opensource, cybersecurity, ai, privacy
canonical_url: https://github.com/qmmughal/OpenScamDefense
---

Most consumer scam checkers ask victims to do something uncomfortable: paste a suspicious bank message, upload a screenshot, or forward an email to a closed cloud API—and then return a single opaque green/red score.

With **OpenScamDefense v1.0.0** (Apache 2.0), we set out to build reusable, self-hostable infrastructure that works **local-first**, **offline-capable**, with **zero mandatory paid AI APIs** and **zero telemetry**.

- **GitHub:** https://github.com/qmmughal/OpenScamDefense
- **Zero-upload live browser demo:** https://huggingface.co/spaces/qmmughal/OpenScamDefense
- **Researcher Discussions:** https://github.com/qmmughal/OpenScamDefense/discussions/11

## 1. Never Opening the Link You Are Inspecting

A phishing checker should never turn into an SSRF primitive or tip off an attacker by fetching a tracking URL. In OpenScamDefense, URL analysis is strictly offline:

- Offline Public Suffix List + standard IDNA normalization
- Punycode (`xn--`), Cyrillic/Greek Unicode homograph, and leetspeak typosquat checks (without blindly flagging every valid IDN domain)
- `@` userinfo deception, raw/private/metadata IP detection, and dangerous schemes (`javascript:`, `data:`)
- Zero outbound socket or DNS requests during URL analysis

The same rule applies to emails (RFC 5322 `.eml` headers/HTML anchor mismatches/dangerous attachments), QR codes (`OpenCV`), screenshots (`RapidOCR` on CPU), static PDF/DOCX/XLSX parsing (never executing macros), and multi-turn conversation timelines.

## 2. One Canonical Rule Specification Across Platforms

Early prototypes duplicated heuristics across Python, the browser extension, and the static demo. In v1.0.0, canonical versioned rules (`rules/`) compile into shared cross-platform bundles consumed by:

- Python engine & FastAPI REST API
- JavaScript browser extension (Chrome, Edge, Firefox — MV3, zero history collection, never reads password values)
- Zero-upload Hugging Face static playground
- 13 regional country packs (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`) and 20 language/script tags

## 3. Why `LOW` Risk Must Never Mean "Safe"

Two rules we enforce everywhere in the schema, CLI, API, and UI:

1. **Risk indices (`0–100`) are uncalibrated heuristics—not probabilities.** We never label `84` as "84% chance of fraud."
2. **A `LOW` risk assessment is never a guarantee of safety.** Novel social engineering, compromised legitimate accounts, and subtle BEC threads can bypass any static rule set.

In addition, optional ML/ONNX/LLM providers are **never allowed to suppress critical deterministic safety rules**, and `trust_remote_code` is disabled by default.

## 4. `OpenScamGuard`: A 10-Tool MCP Server for AI Agents

AI agents increasingly read untrusted emails, open URLs, and propose tool calls. `OpenScamGuard` ships as a standard JSON-RPC 2.0 stdio MCP server (`openscamdefense mcp-serve`) exposing 10 defensive tools:

`check_url`, `check_message`, `check_email`, `check_document`, `check_conversation`, `check_prompt_injection`, `check_payment_request`, `check_tool_action`, `verify_domain`, `explain_risk`.

```json
{
  "mcpServers": {
    "openscamguard": {
      "command": "openscamdefense",
      "args": ["mcp-serve"]
    }
  }
}
```

Crucially, `OpenScamGuard` **never initiates payments or transmits credentials**, blocks seed-phrase/OTP/secret leaks, and refuses to let a low AI risk score override mandatory out-of-band human approval.

## 5. Enterprise Isolation & Human-Centered Safety

- **Enterprise invoice & BEC guard:** Compares supplier bank/IBAN hashes (never plaintext IBANs) and sender domains against registered vendor baselines, enforces strict `tenant_id`-scoped organization ownership and RBAC (`403` on cross-tenant access), emits zero-PII audit events, and sets `auto_approved = False` unconditionally.
- **Family Protection Mode & Recovery Assistant:** Plain-language explanations, large text, high contrast, RTL support, optional browser speech playback, zero surveillance, and 8 guided recovery scenarios (never requesting OTPs, passwords, or seed phrases).
- **Threat Intelligence:** Ed25519-signed offline bundles with rollback protection, STIX 2.1 / TAXII 2.1 / MISP interoperability, and anti-PII/anti-poisoning moderation.

## 6. Quickstart Across Ecosystems

```bash
# Core CLI, REST API & MCP server (Python 3.10+)
pip install openscamdefense
openscamdefense analyze-url "https://paypa1-security-verify.xyz/signin"

# Python SDK
pip install openscamdefense-sdk

# .NET 10 SDK
dotnet add package OpenScamDefense.Sdk

# TypeScript SDK
npm install @qmmughal/openscamdefense-sdk
```

## 7. Honest Limitations (`v1.0.0`)

We'd rather be transparent than hype metrics:

- **Synthetic benchmark suites:** `OpenScamBench v1–v4` currently evaluate 171 labeled synthetic and sanitized hard-negative fixtures—real-world unseen scam campaigns will produce lower recall and higher false positives.
- **Tiered language depth:** Coverage varies across our 20 language/script tags (`docs/LANGUAGE_CAPABILITIES.md`).
- **Voice/deepfake cues:** Research-grade advisory heuristics only—never proof of speaker identity.
- **Optional toolchains:** Local STT/LLM weights require explicit download approval; PostgreSQL requires `psycopg[binary]`; native mobile (`.apk`/`.ipa`) and Tauri installers require target-OS SDKs.
- **Enterprise deployments:** High-risk production environments should still undergo an independent security review.

## Get Involved

We just opened **10 `good first issue` tasks** (country packs for `PH`/`MY`/`SG`, hard-negative benchmarks, crypto calldata selectors, `.NET` cancellation examples, CLI JSONL batch triage, docs, and awareness quizzes):

https://github.com/qmmughal/OpenScamDefense/labels/good%20first%20issue

And if you're a security researcher interested in breaking our heuristics or expanding real-world benchmarks, join us in [Discussions #11](https://github.com/qmmughal/OpenScamDefense/discussions/11).

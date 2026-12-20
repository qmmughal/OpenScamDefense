# OpenScamDefense v1.0.0 — Social & Community Launch Kit

> **Note:** Every metric and claim below matches verified repository outputs on `main` (`v1.0.0`). Always keep honest caveats intact (scores are uncalibrated heuristics, `LOW` risk never guarantees safety, and `OpenScamBench v1–v4` are labeled synthetic/sanitized hard-negative suites—not real-world population accuracy).

## Key Verified Links
- **GitHub (Apache-2.0):** https://github.com/qmmughal/OpenScamDefense
- **Live Browser Demo (Zero Upload):** https://huggingface.co/spaces/qmmughal/OpenScamDefense
- **Core CLI & API (`PyPI`):** https://pypi.org/project/openscamdefense/ (`pip install openscamdefense`)
- **Python SDK (`PyPI`):** https://pypi.org/project/openscamdefense-sdk/ (`pip install openscamdefense-sdk`)
- **.NET 10 SDK (`NuGet`):** https://www.nuget.org/packages/OpenScamDefense.Sdk/ (`dotnet add package OpenScamDefense.Sdk`)
- **TypeScript SDK (`npm`):** https://www.npmjs.com/package/@qmmughal/openscamdefense-sdk (`npm install @qmmughal/openscamdefense-sdk`)
- **60s Demo Video:** `docs/assets/openscamdefense-demo-60s.mp4`
- **README Demo GIF:** `docs/assets/demo.gif`

---

## 1. LinkedIn Launch Post

*(Attach `docs/assets/openscamdefense-demo-60s.mp4` natively to the post.)*

I just released **OpenScamDefense v1.0.0** — an Apache-2.0, local-first, privacy-preserving scam and phishing defense platform for individuals, developers, researchers, and AI agent builders.

Digital scams hurt ordinary people, families, and finance teams every day. Most consumer scam checkers require uploading private messages or screenshots to a closed cloud API, offer little explanation for their verdicts, and lock down their detection rules.

OpenScamDefense takes a different approach:

- **100% local-first & offline-capable:** Checks suspicious SMS/smishing texts, phishing emails (`.eml`), lookalike/punycode/homograph URLs, QR codes, screenshots (`RapidOCR`), PDF/DOCX/XLSX documents, and multi-turn conversations without automatically opening links or calling paid AI APIs.
- **Explainable & honest by design:** Every result includes structured indicators, evidence, detector versions, recommended actions, and uncertainty notes. Risk scores (`0–100`) are explicitly labeled as uncalibrated heuristic indices—and a `LOW` score is never presented as a guarantee of safety.
- **Global & human-centered:** Includes 13 regional country packs, 20 language/script tags (including Urdu, Roman Urdu, Hindi, Hinglish, Arabic, Bengali, Swahili, and more), Family Protection Mode (plain language, large text, high contrast, RTL, optional voice read-aloud, zero surveillance), and an 8-scenario Guided Scam Recovery Assistant.
- **Built for developers & AI agents:** FastAPI REST API, Click+Rich CLI, accessible React PWA, Chrome/Edge/Firefox extensions, `OpenScamGuard` 10-tool MCP server (blocking secret leaks and requiring human approval for sensitive actions), Ed25519-signed STIX 2.1/TAXII 2.1/MISP threat intelligence, and enterprise supplier invoice IBAN-change verification with multi-tenant isolation.
- **Install anywhere:**
  - Python CLI & API: `pip install openscamdefense`
  - Python SDK: `pip install openscamdefense-sdk`
  - .NET 10 SDK: `dotnet add package OpenScamDefense.Sdk`
  - TypeScript SDK: `npm install @qmmughal/openscamdefense-sdk`

**Known limitations (`v1.0.0`):** Our current `OpenScamBench v1–v4` suites use labeled synthetic and sanitized hard-negative fixtures—real-world unseen scam distributions will show lower recall. Optional neural/STT model weights require explicit download approval, and native mobile/Tauri installers require target-OS toolchains.

Try the zero-upload live browser demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
Source code, architecture, & 10 `good first issue` tasks: https://github.com/qmmughal/OpenScamDefense

Feedback, regional country packs, and sanitized hard-negative benchmark contributions are very welcome.

#OpenSource #CyberSecurity #AntiPhishing #PrivacyByDesign #AISafety #MCP #DotNet #Python

---

## 2. X (Twitter) 5-Post Thread

**Post 1/5** *(attach `docs/assets/demo.gif` or `docs/assets/openscamdefense-demo-60s.mp4`)*
> I just shipped **OpenScamDefense v1.0.0** (Apache 2.0) — a local-first, privacy-preserving scam & phishing defense platform that runs offline with zero mandatory paid AI APIs and zero telemetry.
>
> Live zero-upload demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
> GitHub: https://github.com/qmmughal/OpenScamDefense

**Post 2/5**
> What it inspects locally (never opens suspicious URLs):
> • SMS/smishing & phishing emails (`.eml`)
> • Punycode/Unicode homograph & typosquat URLs
> • QR codes & screenshot OCR (`RapidOCR`)
> • Multi-turn grooming conversations
> • Static PDF/DOCX/XLSX docs & voice transcripts
> • 13 country packs & 20 language/script tags

**Post 3/5**
> Honest security posture by default:
> • Scores (`0–100`) are uncalibrated heuristic indices, NOT calibrated probabilities
> • `LOW` risk is never a guarantee of safety
> • `OpenScamGuard` 10-tool MCP server enforces human approval even when an AI risk score is low
> • Enterprise invoice checks never auto-approve transfers

**Post 4/5**
> Multi-ecosystem SDKs (all live at `v1.0.0`):
> • `pip install openscamdefense`
> • `pip install openscamdefense-sdk`
> • `dotnet add package OpenScamDefense.Sdk`
> • `npm install @qmmughal/openscamdefense-sdk`
>
> Plus Chrome/Edge/Firefox extensions, Ed25519-signed STIX 2.1/TAXII 2.1/MISP bundles, and PyPI/NuGet Trusted Publishing.

**Post 5/5**
> Honest v1.0.0 caveat: `OpenScamBench v1–v4` currently evaluates labeled synthetic + sanitized hard-negative fixtures—real-world unseen campaigns will be harder.
>
> Want to help? We just opened 10 scoped `good first issue` tasks (country packs, hard negatives, crypto calldata, a11y, CLI, docs):
> https://github.com/qmmughal/OpenScamDefense/labels/good%20first%20issue

---

## 3. Hacker News (`Show HN`)

**Title:** `Show HN: OpenScamDefense – Local-first, Apache-2.0 scam & phishing defense + MCP guard`

**Body:**
> Hi HN — I built OpenScamDefense (`v1.0.0`, Apache 2.0), a local-first toolkit for triaging suspicious messages, URLs, `.eml` files, QR codes, screenshots, documents, and multi-turn conversations without sending user content to cloud AI APIs or automatically opening links.
>
> Links:
> - Repo: https://github.com/qmmughal/OpenScamDefense
> - Zero-upload browser demo (static HF Space): https://huggingface.co/spaces/qmmughal/OpenScamDefense
> - Packages: `pip install openscamdefense`, `pip install openscamdefense-sdk`, `dotnet add package OpenScamDefense.Sdk`, `npm install @qmmughal/openscamdefense-sdk`
>
> A few design choices you might care about:
> - Deterministic rules + offline IDNA/PSL/homograph parsing come first; optional local ONNX/OCR/STT models never execute `trust_remote_code`.
> - Scores (`0–100`) are explicitly documented as uncalibrated heuristic indices, and `LOW` risk is never represented as guaranteed safety.
> - Includes `OpenScamGuard`, a 10-tool JSON-RPC 2.0 MCP server so AI agents can screen URLs, messages, prompt injections, and payment requests—with mandatory out-of-band approval guardrails that low scores cannot override.
> - Enterprise endpoints enforce tenant-scoped organization ownership, RBAC, and zero-PII audit logs, and never auto-approve supplier invoice transfers.
>
> Current honest limitations:
> - The `OpenScamBench v1–v4` results in the repo are on synthetic and sanitized hard-negative splits (171 samples total across v1–v4), not real-world population benchmarks.
> - Language depth varies by pack (`docs/LANGUAGE_CAPABILITIES.md`).
> - Audio deepfake signals are research-grade heuristics only, never proof of identity.
> - High-risk enterprise production deployments should still get an independent security review.
>
> Happy to answer architecture or threat-modeling questions—or take feedback on where the rules/heuristics fall short.

---

## 4. Reddit (`r/cybersecurity`, `r/opensource`, `r/Python`, `r/dotnet`)

**Title (`r/cybersecurity` / `r/opensource`):**
`OpenScamDefense v1.0.0 (Apache 2.0) — local-first, offline scam & phishing detector + STIX/TAXII/MISP + MCP guard`

**Body:**
> Released **OpenScamDefense v1.0.0** today — an open-source, self-hostable scam and phishing triage toolkit built so individuals and small teams don't have to upload private messages to closed cloud APIs.
>
> **What it does offline:**
> - Text, SMS/smishing, RFC 5322 `.eml`, URL (punycode, Unicode homographs, offline PSL, typosquatting—never visits links), QR (`OpenCV`), screenshot OCR (`RapidOCR`), static PDF/DOCX/XLSX, multi-turn conversation timelines, and voice transcripts.
> - 13 regional country packs (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`) + 20 language/script tags.
> - Family Protection Mode (plain language, large text, high contrast, RTL, no surveillance) & 8-scenario Scam Recovery Assistant.
> - `OpenScamGuard` 10-tool MCP server + enterprise supplier invoice IBAN-change verification with strict tenant isolation & RBAC.
> - Ed25519-signed threat-intel bundles with STIX 2.1 / TAXII 2.1 / MISP interoperability.
>
> **Install:**
> - Python CLI/API: `pip install openscamdefense`
> - Python SDK: `pip install openscamdefense-sdk`
> - .NET 10 SDK: `dotnet add package OpenScamDefense.Sdk`
> - TypeScript SDK: `npm install @qmmughal/openscamdefense-sdk`
> - Zero-upload browser demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
> - GitHub: https://github.com/qmmughal/OpenScamDefense
>
> **Honest caveats:** Risk scores (`0–100`) are uncalibrated heuristics (LOW ≠ guaranteed safe), current `OpenScamBench v1–v4` suites are synthetic/sanitized hard-negative fixtures, and deepfake audio cues are advisory heuristics only.
>
> If you'd like to contribute a country pack, hard-negative test cases, or security review, there are 10 `good first issue` tasks open on GitHub.

---

## 5. Mastodon (`infosec.exchange`) / Short Community Post

> Shipped **OpenScamDefense v1.0.0** (Apache-2.0) — local-first scam, phishing URL, `.eml`, QR, OCR, doc, and conversation triage with zero mandatory cloud APIs or telemetry.
>
> Includes 13 country packs, 20 language/script tags, STIX 2.1 / TAXII 2.1 / MISP Ed25519 bundles, a 10-tool MCP guard (`OpenScamGuard`), and SDKs on PyPI, NuGet (`.NET 10`), and npm.
>
> Caveat: scores are uncalibrated heuristics (`LOW` ≠ safe), and current benchmarks are synthetic/hard-negative splits.
>
> Live zero-upload demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
> Repo & 10 `good first issue` tasks: https://github.com/qmmughal/OpenScamDefense
>
> #infosec #opensource #antiphishing #privacy #mcp

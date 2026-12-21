# Call for Cybersecurity Researchers — OpenScamDefense v1.0.0

**Live GitHub Discussion:** https://github.com/qmmughal/OpenScamDefense/discussions/11
**Security Disclosure Policy:** [SECURITY.md](../SECURITY.md)
**Starter Issues (`good first issue`):** https://github.com/qmmughal/OpenScamDefense/labels/good%20first%20issue

We invite independent security researchers, anti-phishing analysts, privacy engineers, academic researchers, and regional fraud specialists to stress-test, audit, and improve **OpenScamDefense** (Apache-2.0, local-first, zero telemetry).

## Priority Research & Audit Tracks

1. **Threat-Model & Implementation Audit**
   - Offline URL, IDNA, PSL, and Unicode confusable parsing (`core/domain_parser.py`, `detectors/url_analyzer.py`)
   - Enterprise multi-tenant isolation, RBAC, and zero-PII audit logs (`core/enterprise.py`, `api/app.py`)
   - Static document parsing isolation for PDF/DOCX/XLSX (`detectors/document/`)
   - `OpenScamGuard` MCP policy invariants (`integrations/agent_gateway/`, `integrations/mcp/`)
2. **Real-World & Hard-Negative Benchmarks (`OpenScamBench`)**
   - Current `v1–v4` suites total 171 labeled synthetic and sanitized hard-negative samples.
   - We need lawfully obtained, deduplicated, PII-redacted evaluation sets with campaign/domain/temporal splits ([DATASET_CONTRIBUTION_GUIDE.md](DATASET_CONTRIBUTION_GUIDE.md)).
3. **Adversarial & Evasion Testing**
   - Homographs, defanged URLs, QR/image obfuscation, multi-turn grooming escalation, voice-clone advisories, and prompt-injection bypasses.
4. **Regional Country Packs & Low-Resource Languages**
   - Expand beyond 13 country packs (`PK`, `IN`, `US`, `UK`, `CA`, `AU`, `EU`, `SA`, `AE`, `TR`, `ID`, `NG`, `BR`) and 20 language/script tags ([COUNTRY_PACK_GUIDE.md](COUNTRY_PACK_GUIDE.md)).

## Outreach Templates (Copy-Paste Ready)

### Email / Academic Researcher Outreach
> Subject: Invitation to review OpenScamDefense v1.0.0 (Apache-2.0 offline scam & phishing defense)
>
> Hi [Name],
>
> I'm reaching out because of your work on [anti-phishing / usable security / AI agent safety]. I recently released **OpenScamDefense v1.0.0** (Apache 2.0), a local-first scam and phishing triage toolkit with zero mandatory cloud APIs, zero telemetry, canonical cross-platform rules, and a 10-tool MCP server (`OpenScamGuard`).
>
> Because our current `OpenScamBench v1–v4` suites are synthetic/hard-negative fixtures (171 samples), independent adversarial testing, threat-model critique, and real-world hard-negative datasets are the highest-leverage next step.
>
> - Repo & security policy: https://github.com/qmmughal/OpenScamDefense
> - Researcher discussion thread: https://github.com/qmmughal/OpenScamDefense/discussions/11
> - Zero-upload browser demo: https://huggingface.co/spaces/qmmughal/OpenScamDefense
>
> Even brief feedback on blind spots or evaluation methodology would be hugely valuable.
>
> Best,
> Qaiser

### LinkedIn / Mastodon / Infosec Community DM
> Hey [Name] — loved your post on [topic]. I just shipped **OpenScamDefense v1.0.0** (Apache-2.0, local-first scam & phishing defense + 10-tool MCP guard). I'd really value independent eyes from security researchers on our threat model, enterprise tenant isolation, and synthetic-to-real benchmark gap: https://github.com/qmmughal/OpenScamDefense/discussions/11. No pressure at all — thanks for everything you share!

### OWASP / Infosec Slack / Discord Channel Post
> Open-source call for review: **OpenScamDefense v1.0.0** (Apache-2.0) — offline URL/SMS/`.eml`/QR/doc scam triage, Ed25519 STIX/TAXII/MISP intel, and `OpenScamGuard` (10-tool MCP server). We're explicitly looking for researchers to break our heuristics, audit tenant isolation/document parsers, and expand `OpenScamBench` beyond synthetic splits: https://github.com/qmmughal/OpenScamDefense/discussions/11 (10 `good first issue` tasks open too).

## Ground Rules
- Never share real victim messages, credentials, OTPs, seed phrases, IBANs, or unverified accusations about individuals.
- Report potential security vulnerabilities privately per [SECURITY.md](../SECURITY.md).

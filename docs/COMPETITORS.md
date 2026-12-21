# Competitive Landscape (`COMPETITORS.md`)

This matrix compares OpenScamDefense against representative open-source tools, threat intelligence feeds, and closed-source consumer assistants identified during Phase 0 research.

| Solution | Category | License / Access | Offline / Local-First | Explainable to Ordinary Users | Multi-Scam Taxonomy (Text + URL) | Privacy Posture | Key Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Apache SpamAssassin** | Open-source MTA filter | Apache-2.0 | Yes (with local rules) | Technical score rules only | Email-centric | High (self-hosted) | Designed for mail servers; not tailored for consumer SMS/URL/social-engineering UX. |
| **Rspamd** | Open-source MTA filter | Apache-2.0 | Yes | Rule symbols | Email & HTML links | High (self-hosted) | Server infrastructure focus; lacks consumer accessibility, CLI/SDK scam workflows. |
| **Phishpedia** | Academic deep learning | Research / check repo | Local GPU/CPU | Visual logo match | Webpage screenshot + brand list | High (self-hosted) | Heavy model/brand-kit requirements; no text/SMS/job/romance scam pipeline. |
| **MetaMask `eth-phishing-detect`** | Open-source Web3 blocklist | Permissive OSS | Yes (local JSON list) | Binary blocklist match | Crypto domains only | High | Narrowly scoped to Web3 phishing domains; no text or general fraud analysis. |
| **dnstwist** | Open-source domain tool | Apache-2.0 | Uses active DNS/WHOIS | Technical domain list | Domain permutations only | Local CLI | Enumeration/reconnaissance tool rather than consumer risk assessment. |
| **URLhaus / OpenPhish** | Threat intel feeds | ToS / Free non-commercial vs. Paid Pro | Syncable feed | Minimal metadata | URLs only | Queries may expose lookups | Not a standalone text/social-engineering analyzer; commercial usage restrictions apply. |
| **Bitdefender Scamio** | Consumer AI chatbot | Closed-source (Free consumer) | No (Cloud only) | Conversational prose | Text, URL, screenshot | Cloud ingestion; AI training terms | Black-box, no self-hosting, no auditability, no open SDK or reproducible benchmark. |
| **Norton Genie** | Consumer AI assistant | Closed-source (Freemium) | No (Cloud only) | Conversational prose | Text, URL, screenshot | Cloud ingestion; vendor ecosystem | Closed-source, platform-gated features, no verifiable calibration or local mode. |
| **ScamAdviser** | Consumer domain scorer | Closed-source | No (Cloud only) | Trust score + domain facts | Websites / domains | Cloud query logging | Weak on raw text/SMS scams; vulnerable to aged compromised domains. |
| **OpenScamDefense (Ours)** | Open-source defense platform | **Apache-2.0** | **Yes (Zero-network MVP)** | **Plain-language + evidence + actions** | **Text, URL, 11+ scam categories** | **No telemetry; opt-in local SQLite; PII redaction** | **MVP rule baseline has narrower multilingual & context depth until M2 ML/OCR modules ship.** |

## Measurable Differentiation Summary

1. **Auditability:** Every risk assessment traces back to named detector versions, rule/indicator IDs, and extracted evidence snippets.
2. **Safety Without Cloud Exposure:** Users can paste sensitive messages or suspicious URLs locally without sending personal data to third-party LLM APIs.
3. **Honest Uncertainty:** Unlike tools that display opaque trust percentages, OpenScamDefense explicitly states when scores are uncalibrated and highlights uncertainty when input is short, ambiguous, or evaluated in rule-only mode.

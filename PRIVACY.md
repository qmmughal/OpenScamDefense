# Privacy Policy & Privacy-by-Design (`PRIVACY.md`)

OpenScamDefense is built for ordinary people, journalists, researchers, and organizations who may need to inspect highly sensitive messages (financial alerts, family conversations, job offers, or personal emails). Protecting user privacy is a primary engineering requirement.

---

## 1. Core Privacy Guarantees

1. **Local-First Processing:** Text and URL analysis executes locally on the user's machine or self-hosted instance without contacting external AI APIs or threat-lookup services by default.
2. **Zero Mandatory Telemetry:** OpenScamDefense collects no analytics, crash beacons, usage metrics, or device fingerprints.
3. **Anonymous Use:** No account, login, email address, or registration is required to use the CLI, REST API, or Web Application.
4. **Opt-In Local History Only:** Analysis results are **not** saved to disk unless the user explicitly opts in (`--save` in CLI, `save_to_history=true` in API, or checking the opt-in box in the Web UI).
5. **User Control & Deletion:** Saved local SQLite records can be inspected, exported, deleted individually, or wiped completely with one action (`DELETE /api/v1/history` or `openscamdefense history clear`).
6. **Privacy-Preserving Logging:** `core/security.py:redact_sensitive_text()` masks email addresses, phone numbers, and long digit sequences before any diagnostic log message is emitted.

---

## 2. Optional Features & Explicit Consent

When future milestones introduce optional external AI providers or community threat-intelligence sharing:

- External providers remain **disabled by default** and require explicit user configuration and consent.
- Threat-intelligence exports (`protocol/schema.py`) enforce strict anti-PII validation so private conversations, personal emails, phone numbers, credentials, and unverified accusations about individuals cannot be exported into shared bundles.

---

## 3. Ethical Dataset & Benchmark Policy

- Milestone 1 (`OpenScamBench` `synthetic_eval_v1.jsonl`) uses **100% synthetic** scam and legitimate fixtures authored specifically for evaluation.
- Real victim messages must **never** be published in datasets, tests, or Hugging Face repositories without lawful basis, explicit informed consent, documented provenance, deduplication, and rigorous PII scrubbing.

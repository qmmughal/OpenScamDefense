# Model Card: OpenScamDefense Deterministic Baseline (`deterministic-rules-v1`)

- **License:** Apache-2.0
- **Type:** Deterministic rule + Unicode/IDNA/edit-distance URL & email analyzer (no neural weights)
- **Intended Use:** Offline-first consumer, developer, and researcher triage of suspicious text, URLs, emails, and QR payloads.
- **Safety & Calibration:** Outputs an uncalibrated `0–100` heuristic risk index and explicit `UncertaintyAssessment`. Never represents low risk as a guarantee of safety.
- **Limitations:** Cannot infer novel social engineering wording outside authored rules; URL checks are strictly offline without WHOIS or live page inspection; screenshot OCR requires optional host Tesseract/EasyOCR.

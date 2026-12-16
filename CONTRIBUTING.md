# Contributing to OpenScamDefense

Thank you for helping protect people worldwide from scams, phishing, and social engineering!

## Ground Rules

1. **Privacy & Ethics:** Never commit real victim messages, personal email addresses, phone numbers, credentials, or private screenshots. Use synthetic fixtures for all tests and benchmarks.
2. **Defensive Only:** Never add code that visits suspicious URLs automatically, executes attachments, or contacts scammers.
3. **Explainability:** Every new indicator must provide a plain-language explanation and practical defensive advice understandable by non-technical users.
4. **Honest Metrics:** Never exaggerate accuracy or represent uncalibrated heuristic scores as probabilities.

## Development Setup

```powershell
python -m venv --system-site-packages .venv
.\.venv\Scripts\python.exe -m pip install -e . --no-build-isolation --no-deps
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

For the web frontend:

```powershell
cd web
npm install
npx tsc --noEmit
npm run build
```

## Good First Issues (Contributor Starter Tasks)

1. **`good-first-issue`: Add regional impersonation patterns (e.g., national postal/tax agencies)** — Add unit-tested synthetic patterns + official domain allowlists in `detectors/`.
2. **`good-first-issue`: Improve multilingual scam indicators** — Add verified high-signal scam phrases for Spanish, French, Portuguese, Arabic, Urdu, Hindi, or Indonesian with negative-guard tests.
3. **`good-first-issue`: Expand `OpenScamBench` hard-negative legitimate fixtures** — Add realistic benign messages (bank 2FA notices, parcel tracking updates, recruiter invites) to guard against false positives.
4. **`good-first-issue`: Accessibility audit on Web UI** — Test keyboard navigation, screen-reader landmarks, and high-contrast themes.

## Pull Request Checklist

- [ ] Design & limitations documented
- [ ] Unit/integration tests added and executed locally
- [ ] No real PII or victim data included
- [ ] `OpenScamBench` run with no regression in false-positive rate

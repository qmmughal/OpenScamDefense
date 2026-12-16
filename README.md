# OpenScamDefense

**Local-first, explainable, privacy-preserving open-source defense against digital scams, phishing, financial fraud, impersonation, and social engineering.**

> [!IMPORTANT]
> **Safety & Limitations Notice:** OpenScamDefense is a defensive risk-assessment tool. A **LOW** risk assessment is **never** a guarantee of safety, and numeric risk scores (`0–100`) are uncalibrated heuristic indices—not calibrated probabilities. Always verify unexpected requests through an official channel you look up independently.

## Key Principles

- **Zero Mandatory Cloud APIs or Telemetry:** Runs offline on CPU using deterministic rules and structural URL analysis by default.
- **Strictly Defensive:** Suspicious URLs are analyzed purely offline—never visited, crawled, or resolved.
- **Explainable by Design:** Every result reports detected indicators, exact evidence snippets, detector versions, uncertainty level, recommended defensive actions, and limitations.
- **Privacy First:** Anonymous usage with zero registration; local history storage is opt-in and deletable at any time.

## 5-Minute Quickstart (Milestone 1 MVP)

### 1. Install Python Backend & CLI

```powershell
python -m venv --system-site-packages .venv
.\.venv\Scripts\python.exe -m pip install -e . --no-build-isolation --no-deps
```

### 2. Analyze Suspicious Text or URL via CLI

```powershell
.\.venv\Scripts\openscamdefense.exe analyze-text "URGENT: Your bank account is suspended. Verify at http://93.184.216.34/login"
.\.venv\Scripts\openscamdefense.exe analyze-url "https://paypa1-security-verify.xyz/signin"
.\.venv\Scripts\openscamdefense.exe benchmark --output-md benchmarks/results/latest_report.md
```

### 3. Start the Local REST API

```powershell
.\.venv\Scripts\openscamdefense.exe serve --host 127.0.0.1 --port 8000
```

Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

### 4. Start the Accessible Web Application

```powershell
cd web
npm install
npm run dev
```

### 5. Docker Compose Deployment

```powershell
docker compose -f deployment/docker-compose.yml up --build
```

## Observed Milestone 1 Baseline (`OpenScamBench`)

On the bundled 64-sample synthetic evaluation suite ([synthetic_eval_v1.jsonl](benchmarks/datasets/synthetic_eval_v1.jsonl) — 44 synthetic scams, 20 legitimate hard-negatives; see [latest_report.md](benchmarks/results/latest_report.md)):

- **Precision / Recall / F1:** `1.0000` / `1.0000` / `1.0000` (`TP=44, FP=0, TN=20, FN=0`)
- **Legitimate False-Positive Rate:** `0.0000`
- **Mean / P95 Latency:** `0.203 ms` / `0.459 ms`
- **Process RSS Memory:** `46.06 MB`

*Note:* This synthetic suite evaluates baseline coverage across known scam categories, homographs, prompt-injection attempts, and hard-negative legitimate notices; real-world unseen scam distributions will show lower recall until Milestone 2 ML models and expanded corpora are integrated.

## Documentation

- [RESEARCH.md](RESEARCH.md) — Competitive, dataset, model & standards research
- [COMPETITORS.md](COMPETITORS.md) — Feature & privacy comparison matrix
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design & monorepo structure
- [SECURITY.md](SECURITY.md) — Threat model, defensive controls & vulnerability disclosure
- [PRIVACY.md](PRIVACY.md) — Privacy-by-design commitments
- [ROADMAP.md](ROADMAP.md) — Milestones 1–4
- [PROJECT_STATUS.md](PROJECT_STATUS.md) — Live component & verification status
- [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md) — Writing custom `BaseDetector` plugins

## License

Original source code is licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for dependencies, datasets, and model license tracking.

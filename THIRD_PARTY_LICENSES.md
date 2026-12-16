# Third-Party Licenses & Provenance (`THIRD_PARTY_LICENSES.md`)

OpenScamDefense original source code is licensed under the **Apache License 2.0**.
This file tracks code dependencies, evaluation datasets, and planned optional models separately.

## 1. Python Core & API Dependencies

| Package | License | Role |
| :--- | :--- | :--- |
| `fastapi` | MIT | REST API & OpenAPI schema generation |
| `starlette` | BSD-3-Clause | ASGI middleware & HTTP primitives |
| `pydantic` | MIT | Schema validation & typed models |
| `uvicorn` | BSD-3-Clause | ASGI HTTP server |
| `click` | BSD-3-Clause | CLI framework |
| `rich` | MIT | Accessible terminal output formatting |
| `idna` | BSD-3-Clause | IDNA / Punycode domain decoding |
| `psutil` | BSD-3-Clause | CPU/RAM compatibility & benchmark resource checks |
| `httpx` | BSD-3-Clause | TestClient transport & optional local Ollama HTTP client |

## 2. Web Frontend Dependencies (`web/`)

| Package | License | Role |
| :--- | :--- | :--- |
| `react` / `react-dom` | MIT | Accessible UI rendering |
| `typescript` | Apache-2.0 | Static typing |
| `vite` / `@vitejs/plugin-react` | MIT | Build tooling & dev server |

## 3. Datasets

| Dataset | License | Status in OpenScamDefense |
| :--- | :--- | :--- |
| `benchmarks/datasets/synthetic_eval_v1.jsonl` | Apache-2.0 | Bundled synthetic evaluation suite authored for OpenScamBench |
| `ealvaradob/phishing-dataset` (HF) | Apache-2.0 | Evaluated in `RESEARCH.md` for future M2/M3 training/evaluation |
| `difraud/difraud` (HF) | MIT | Evaluated in `RESEARCH.md` for future M2/M3 multi-domain evaluation |
| SpamShield Dataset | CC-BY-4.0 | Evaluated in `RESEARCH.md` for future multilingual work (requires attribution) |
| UCI SMS Spam Collection | Academic / mixed sub-corpora | **Not bundled**; research reference only due to sub-corpus licensing caveats |

## 4. Planned Optional ML Models (Not Bundled in MVP)

| Model | License | Policy |
| :--- | :--- | :--- |
| `ealvaradob/bert-finetuned-phishing` | Apache-2.0 | Candidate optional model for M2 (`trust_remote_code=False`, SHA-256 verified) |

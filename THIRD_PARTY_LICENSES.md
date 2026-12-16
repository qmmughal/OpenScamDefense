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
| `httpx` | BSD-3-Clause | TestClient transport, Python SDK & optional local Ollama HTTP client |
| `onnxruntime` / `onnx` | MIT / Apache-2.0 | Local CPU neural classifier inference & ONNX export |
| `rapidocr-onnxruntime` | Apache-2.0 | Local CPU ONNX screenshot OCR engine |
| `cryptography` | Apache-2.0 / BSD-3-Clause | Ed25519 asymmetric threat-indicator signing & verification |
| `playwright` (dev/test) | Apache-2.0 | Real headless Chrome UI E2E verification |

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

## 4. Bundled & Optional ML Models

| Model | License | Policy |
| :--- | :--- | :--- |
| `models/artifacts/osd_text_mlp_v1.onnx` | Apache-2.0 | Bundled 0.5 MB CPU ONNX MLP trained on disjoint `synthetic_train_v1.jsonl` (pinned SHA-256 verified) |
| `ealvaradob/bert-finetuned-phishing` | Apache-2.0 | Optional M2/M3 candidate (`local_files_only=True`, `trust_remote_code=False`) |

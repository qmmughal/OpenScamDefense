# Local AI Model Integration Guide

All model adapters implement `BaseModelProvider` (`providers/base.py`) and register via `ModelRegistry` (`providers/registry.py`) and `LocalModelManager` (`providers/model_manager.py`).

## Security Requirements
- **Zero Remote Code Execution**: `trust_remote_code=False` is mandatory and enforced programmatically.
- **Explicit Consent**: Downloads require `allow_download=True`.
- **Integrity & Licensing**: Artifacts must match a verified SHA-256 digest and carry an approved open-source license (`Apache-2.0`, `MIT`, `BSD-3-Clause`, `BSD-2-Clause`).
- **Deterministic Non-Override**: Model outputs are strictly advisory and cannot suppress critical deterministic safety indicators.

## Operating Profiles
- `LITE`: Canonical rules and compact CPU baselines (≤ 1 GB RAM).
- `STANDARD`: Quantized INT8 ONNX, RapidOCR, OpenCV visual fusion, and optional local STT (≤ 4 GB RAM).
- `ADVANCED`: Local Ollama / llama.cpp advisors and CUDA/MPS acceleration (≤ 16 GB RAM).

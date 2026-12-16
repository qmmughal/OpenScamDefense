# ADR 0001: Local-First Monorepo and Deterministic Rule Baseline

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Most consumer scam-checkers require uploading personal messages or screenshots to closed-source cloud LLMs. That exposes sensitive user data, introduces paid API dependencies, fails offline, and breaks reproducibility.

## Decision

1. Organize OpenScamDefense as a modular monorepo mapped under the `openscamdefense` Python namespace alongside a React/TypeScript web frontend (`web/`).
2. Ship a **deterministic, zero-network rule and structural-analysis baseline** (`RuleOnlyProvider` + `TextScamDetector` + `OfflineURLDetector`) as Milestone 1 so any user can install and run analyses within 5 minutes on CPU without downloading gigabyte model weights or providing API keys.
3. Keep optional ML runtimes (`ONNXProvider`, `HFTransformersProvider`, `OllamaProvider`) behind `BaseModelProvider` with explicit opt-in, SHA-256 verification, and `trust_remote_code=False`.

## Consequences

- Zero network exposure and predictable sub-5ms local latency in the MVP.
- Narrower nuanced/non-English generalization until Milestone 2 optional ML models and expanded language packs are integrated and benchmarked.

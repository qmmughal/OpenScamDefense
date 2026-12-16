# ADR 0002: Explainable Risk Scoring and Explicit Uncertainty

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Presenting raw heuristic scores or uncalibrated classifier outputs as "98% scam probability" or labeling low-signal inputs as "Safe" misleads vulnerable users and encourages misplaced confidence.

## Decision

1. Combine indicator weights via diminishing-returns noisy-OR fusion mapped to a `0–100` heuristic index (`risk_score`), adding a bounded synergy bonus when independent text and URL detectors corroborate risk.
2. Categorize scores as `low` (`<25`), `moderate` (`25–54`), `high` (`55–79`), or `critical` (`>=80`). Never emit `"safe"`.
3. Include a mandatory `UncertaintyAssessment` (`low`, `medium`, `high`), `score_interpretation`, and `limitations` list on every `AnalysisResult`.

## Consequences

- Every score is traceable to concrete indicators and evidence snippets.
- Users are explicitly warned when short inputs, rule-only operation, or limited language coverage increase uncertainty.

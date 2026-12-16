"""Deterministic rule-only provider (active MVP default requiring zero models)."""

from __future__ import annotations

from typing import Dict, Optional

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
)


class RuleOnlyProvider(BaseModelProvider):
    """Default zero-dependency provider operating solely with deterministic detectors."""

    name = "rule_only"
    kind = ProviderKind.RULE_ONLY

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            name=self.name,
            kind=self.kind,
            available=True,
            enabled=True,
            active_model="deterministic-rules-v1",
            details="Active default MVP provider. Runs 100% offline on CPU without external AI APIs or model downloads.",
        )

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        return ProviderPrediction(
            provider_name=self.name,
            model_id="deterministic-rules-v1",
            advisory_score=None,
            label="rule_only",
            rationale="Rule-only mode active; scoring relies exclusively on explainable deterministic detectors.",
        )

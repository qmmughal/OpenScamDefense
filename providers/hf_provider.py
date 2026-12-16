"""Optional Hugging Face Transformers provider enforcing trust_remote_code=False."""

from __future__ import annotations

import importlib.util
from typing import Dict, Optional

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
    SecurityPolicyError,
)


class HFTransformersProvider(BaseModelProvider):
    """Adapter for Hugging Face Transformers classifiers with remote code execution disabled."""

    name = "hf_transformers"
    kind = ProviderKind.HUGGINGFACE

    def __init__(
        self,
        model_id: str = "ealvaradob/bert-finetuned-phishing",
        local_only: bool = True,
        trust_remote_code: bool = False,
        enabled: bool = False,
    ) -> None:
        if trust_remote_code:
            raise SecurityPolicyError(
                "HFTransformersProvider forbids trust_remote_code=True by security policy."
            )
        self.model_id = model_id
        self.local_only = local_only
        self.trust_remote_code = False
        self.enabled = enabled

    def status(self) -> ProviderStatus:
        has_tf = importlib.util.find_spec("transformers") is not None
        if not has_tf:
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=self.model_id,
                details="Optional dependency 'transformers' is not installed (install with `pip install .[ml-hf]`).",
            )
        if not self.enabled:
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=self.model_id,
                details="Disabled by default (no automatic model downloads; trust_remote_code=False enforced).",
            )
        return ProviderStatus(
            name=self.name,
            kind=self.kind,
            available=True,
            enabled=True,
            active_model=self.model_id,
            details="Local-only Hugging Face inference enabled with trust_remote_code=False.",
        )

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        st = self.status()
        if not st.available:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=[st.details],
            )
        # Execution intentionally gated behind explicit local_files_only=True in M2
        return ProviderPrediction(
            provider_name=self.name,
            model_id=self.model_id,
            warnings=["Local model weights not loaded in MVP rule-only baseline."],
        )

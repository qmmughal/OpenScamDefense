"""Optional Hugging Face Transformers provider enforcing trust_remote_code=False and local-only loading."""

from __future__ import annotations

import importlib.util
import sys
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
        revision: str = "main",
    ) -> None:
        if trust_remote_code:
            raise SecurityPolicyError(
                "HFTransformersProvider forbids trust_remote_code=True by security policy."
            )
        self.model_id = model_id
        self.local_only = local_only
        self.trust_remote_code = False
        self.enabled = enabled
        self.revision = revision
        self._tokenizer = None
        self._model = None

    def status(self) -> ProviderStatus:
        has_tf = "transformers" in sys.modules or importlib.util.find_spec("transformers") is not None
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

    def _load_local(self) -> None:
        if self._tokenizer is not None and self._model is not None:
            return
        from transformers import (  # type: ignore[import-not-found]
            AutoModelForSequenceClassification,
            AutoTokenizer,
        )

        # Hard security invariant: never execute untrusted remote model code
        self._tokenizer = AutoTokenizer.from_pretrained(  # nosec B615 - pinned revision & trust_remote_code=False
            self.model_id,
            revision=self.revision,
            local_files_only=self.local_only,
            trust_remote_code=False,
        )
        self._model = AutoModelForSequenceClassification.from_pretrained(  # nosec B615
            self.model_id,
            revision=self.revision,
            local_files_only=self.local_only,
            trust_remote_code=False,
        )
        self._model.eval()

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        st = self.status()
        if not st.available:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=[st.details],
            )
        try:
            import torch

            self._load_local()
            encoded = self._tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=512,
            )
            with torch.no_grad():
                outputs = self._model(**encoded)
                probs = torch.softmax(outputs.logits, dim=-1)[0]
                scam_prob = float(probs[-1].item()) if probs.numel() >= 2 else float(probs[0].item())
            score = round(max(0.0, min(100.0, scam_prob * 100.0)), 1)
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                advisory_score=score,
                label="scam_signal" if score >= 55.0 else "low_signal",
                rationale="Local Hugging Face Transformers sequence classification advisory.",
            )
        except Exception as exc:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=[f"Hugging Face local inference unavailable: {type(exc).__name__}"],
            )

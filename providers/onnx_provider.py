"""Optional ONNX Runtime provider adapter (strictly verified local artifacts)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Dict, Optional

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
)
from openscamdefense.providers.registry import verify_file_checksum


class ONNXProvider(BaseModelProvider):
    """Adapter for local ONNX Runtime scam/phishing models (M2 optional runtime)."""

    name = "onnx_runtime"
    kind = ProviderKind.ONNX

    def __init__(
        self,
        model_path: Optional[Path] = None,
        expected_sha256: Optional[str] = None,
        model_id: str = "unconfigured-onnx",
    ) -> None:
        self.model_path = Path(model_path) if model_path else None
        self.expected_sha256 = expected_sha256
        self.model_id = model_id

    def status(self) -> ProviderStatus:
        has_ort = importlib.util.find_spec("onnxruntime") is not None
        if not has_ort:
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=None,
                details="Optional dependency 'onnxruntime' is not installed (install with `pip install .[ml-onnx]`).",
            )
        if not self.model_path or not self.model_path.exists():
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=None,
                details="ONNX Runtime installed, but no local verified .onnx model artifact is configured.",
            )
        return ProviderStatus(
            name=self.name,
            kind=self.kind,
            available=True,
            enabled=True,
            active_model=self.model_id,
            details=f"Local ONNX artifact configured at {self.model_path.name}.",
        )

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        st = self.status()
        if not st.available or not self.model_path:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=[st.details],
            )
        if self.expected_sha256:
            verify_file_checksum(self.model_path, self.expected_sha256)
        return ProviderPrediction(
            provider_name=self.name,
            model_id=self.model_id,
            warnings=["Tokenizer/ONNX session execution is scheduled for Milestone 2 model packs."],
        )

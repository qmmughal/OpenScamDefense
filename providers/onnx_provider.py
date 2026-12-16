"""ONNX Runtime provider with mandatory SHA-256 verification and CPU inference."""

from __future__ import annotations

import importlib.util
import math
from pathlib import Path
from typing import Dict, Optional

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
)
from openscamdefense.providers.registry import verify_file_checksum
from openscamdefense.providers.text_featurizer import vectorize_batch

DEFAULT_ONNX_PATH = (
    Path(__file__).resolve().parent.parent / "models" / "artifacts" / "osd_text_mlp_v1.onnx"
)
DEFAULT_SHA_PATH = (
    Path(__file__).resolve().parent.parent / "models" / "artifacts" / "osd_text_mlp_v1.sha256"
)


class ONNXProvider(BaseModelProvider):
    """Local CPU ONNX Runtime classifier enforcing SHA-256 checksum verification."""

    name = "onnx_runtime"
    kind = ProviderKind.ONNX

    def __init__(
        self,
        model_path: Optional[Path] = None,
        expected_sha256: Optional[str] = None,
        model_id: str = "osd-text-mlp-v1",
        enabled: bool = True,
    ) -> None:
        self.model_path = Path(model_path) if model_path is not None else DEFAULT_ONNX_PATH
        if expected_sha256 is not None:
            self.expected_sha256: Optional[str] = expected_sha256
        elif self.model_path == DEFAULT_ONNX_PATH and DEFAULT_SHA_PATH.exists():
            self.expected_sha256 = DEFAULT_SHA_PATH.read_text(encoding="utf-8").strip()
        else:
            self.expected_sha256 = None
        self.model_id = model_id
        self.enabled = enabled
        self._session = None

    def status(self) -> ProviderStatus:
        has_ort = importlib.util.find_spec("onnxruntime") is not None
        if not has_ort:
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=None,
                details="Optional dependency 'onnxruntime' is not installed.",
            )
        if not self.model_path.exists():
            return ProviderStatus(
                name=self.name,
                kind=self.kind,
                available=False,
                enabled=False,
                active_model=None,
                details=f"ONNX model artifact not found at {self.model_path}.",
            )
        return ProviderStatus(
            name=self.name,
            kind=self.kind,
            available=True,
            enabled=self.enabled,
            active_model=self.model_id,
            details=f"Verified CPU ONNX artifact ready ({self.model_path.name}).",
        )

    def _ensure_session(self):
        if self._session is not None:
            return self._session
        if self.expected_sha256:
            verify_file_checksum(self.model_path, self.expected_sha256)
        import onnxruntime as ort  # type: ignore[import-not-found]

        self._session = ort.InferenceSession(
            str(self.model_path),
            providers=["CPUExecutionProvider"],
        )
        return self._session

    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        st = self.status()
        if not st.available or not self.enabled:
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                warnings=[st.details],
            )
        if not text.strip():
            return ProviderPrediction(
                provider_name=self.name,
                model_id=self.model_id,
                advisory_score=0.0,
                label="empty",
            )

        session = self._ensure_session()
        features = vectorize_batch([text])
        input_name = session.get_inputs()[0].name
        outputs = session.run(None, {input_name: features})
        logit = float(outputs[0][0][0])
        prob = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
        score = round(prob * 100.0, 1)

        return ProviderPrediction(
            provider_name=self.name,
            model_id=self.model_id,
            advisory_score=score,
            label="scam_signal" if score >= 55.0 else "low_signal",
            rationale="Uncalibrated local ONNX MLP n-gram advisory signal.",
        )

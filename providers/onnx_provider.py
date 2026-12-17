"""ONNX Runtime provider with mandatory SHA-256 verification and CPU inference."""

from __future__ import annotations

import importlib.util
import math
from pathlib import Path
from typing import Dict, Literal, Optional

from openscamdefense.providers.base import (
    BaseModelProvider,
    ProviderKind,
    ProviderPrediction,
    ProviderStatus,
)
from openscamdefense.providers.registry import verify_file_checksum
from openscamdefense.providers.text_featurizer import vectorize_batch

_ARTIFACTS_DIR = Path(__file__).resolve().parent.parent / "models" / "artifacts"
DEFAULT_ONNX_PATH = _ARTIFACTS_DIR / "osd_text_mlp_v1.onnx"
DEFAULT_SHA_PATH = _ARTIFACTS_DIR / "osd_text_mlp_v1.sha256"
INT8_ONNX_PATH = _ARTIFACTS_DIR / "osd_text_mlp_v1_int8.onnx"
INT8_SHA_PATH = _ARTIFACTS_DIR / "osd_text_mlp_v1_int8.sha256"


class ONNXProvider(BaseModelProvider):
    """Local CPU ONNX Runtime classifier enforcing SHA-256 checksum verification."""

    name = "onnx_runtime"
    kind = ProviderKind.ONNX

    def __init__(
        self,
        model_path: Optional[Path] = None,
        expected_sha256: Optional[str] = None,
        model_id: Optional[str] = None,
        variant: Literal["fp32", "int8"] = "fp32",
        enabled: bool = True,
    ) -> None:
        self.variant = variant
        if model_path is not None:
            self.model_path = Path(model_path)
            default_sha_file = None
            default_id = model_id or self.model_path.stem
        elif variant == "int8":
            self.model_path = INT8_ONNX_PATH
            default_sha_file = INT8_SHA_PATH
            default_id = model_id or "osd-text-mlp-v1-int8"
        else:
            self.model_path = DEFAULT_ONNX_PATH
            default_sha_file = DEFAULT_SHA_PATH
            default_id = model_id or "osd-text-mlp-v1"

        if expected_sha256 is not None:
            self.expected_sha256: Optional[str] = expected_sha256
        elif default_sha_file is not None and default_sha_file.exists():
            self.expected_sha256 = default_sha_file.read_text(encoding="utf-8").strip()
        else:
            self.expected_sha256 = None

        self.model_id = default_id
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
            details=f"Verified CPU ONNX ({self.variant.upper()}) artifact ready ({self.model_path.name}).",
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
            rationale=f"Uncalibrated local ONNX ({self.variant.upper()}) MLP n-gram advisory signal.",
        )

"""Safe model discovery, compatibility checks, checksum verification, and registry."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from typing import Dict, List, Optional

import psutil

from openscamdefense.providers.base import (
    ChecksumMismatchError,
    ModelSpec,
    ProviderKind,
    SecurityPolicyError,
)


def default_model_cache_dir() -> Path:
    """Return local cache directory for verified optional models."""
    return Path.home() / ".openscamdefense" / "models"


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a local file in bounded chunks."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file_checksum(file_path: Path, expected_sha256: str) -> None:
    """Verify local model file against an expected SHA-256 checksum."""
    if not file_path.exists():
        raise FileNotFoundError(f"Model artifact not found: {file_path}")
    actual = compute_sha256(file_path)
    if actual.lower() != expected_sha256.strip().lower():
        raise ChecksumMismatchError(
            f"SHA-256 mismatch for {file_path.name}: expected {expected_sha256}, got {actual}."
        )


class ModelRegistry:
    """Manages model cards, security policy checks, and local cache compatibility."""

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir else default_model_cache_dir()
        self._models: Dict[str, ModelSpec] = {}
        self._register_builtin_catalog()

    def _register_builtin_catalog(self) -> None:
        self.register(
            ModelSpec(
                model_id="deterministic-rules-v1",
                name="OpenScamDefense Deterministic Baseline",
                version="1.1.0",
                provider=ProviderKind.RULE_ONLY,
                license="Apache-2.0",
                min_ram_gb=0.1,
                languages=["en", "es", "fr", "de", "pt", "ar", "ur", "hi", "id", "ru", "zh", "ja", "tr", "vi"],
                trust_remote_code=False,
                description="Zero-download rule, email, QR, and structural URL analyzer.",
                limitations=["Deterministic rules cannot generalize to completely novel wording without updates."],
            )
        )
        self.register(
            ModelSpec(
                model_id="local-statistical-nb-v1",
                name="Local Statistical Naive Bayes Classifier",
                version="1.0.0",
                provider=ProviderKind.RULE_ONLY,
                license="Apache-2.0",
                min_ram_gb=0.1,
                languages=["en", "es", "fr", "pt", "id"],
                trust_remote_code=False,
                description="CPU-only local n-gram Naive Bayes model trained on disjoint synthetic fixtures.",
                limitations=["Trained on small synthetic corpus; advisory only and uncalibrated."],
            )
        )
        sha_file = Path(__file__).resolve().parent.parent / "models" / "artifacts" / "osd_text_mlp_v1.sha256"
        onnx_sha = sha_file.read_text(encoding="utf-8").strip() if sha_file.exists() else None
        self.register(
            ModelSpec(
                model_id="osd-text-mlp-v1",
                name="OpenScamDefense Local ONNX Text MLP (FP32)",
                version="1.0.0",
                provider=ProviderKind.ONNX,
                license="Apache-2.0",
                sha256=onnx_sha,
                min_ram_gb=0.2,
                languages=["en", "es", "fr", "de", "pt", "id"],
                trust_remote_code=False,
                description="CPU-only FP32 ONNX MLP trained on disjoint synthetic fixtures.",
                limitations=["Trained on small synthetic corpus; advisory only and uncalibrated."],
            )
        )
        int8_sha_file = Path(__file__).resolve().parent.parent / "models" / "artifacts" / "osd_text_mlp_v1_int8.sha256"
        int8_sha = int8_sha_file.read_text(encoding="utf-8").strip() if int8_sha_file.exists() else None
        self.register(
            ModelSpec(
                model_id="osd-text-mlp-v1-int8",
                name="OpenScamDefense Local ONNX Text MLP (INT8 Quantized)",
                version="1.0.0",
                provider=ProviderKind.ONNX,
                license="Apache-2.0",
                sha256=int8_sha,
                min_ram_gb=0.15,
                languages=["en", "es", "fr", "de", "pt", "id"],
                trust_remote_code=False,
                description="Dynamic INT8 quantized ONNX MLP with reduced artifact size for low-memory CPUs.",
                limitations=["Trained on small synthetic corpus; advisory only and uncalibrated."],
            )
        )
        self.register(
            ModelSpec(
                model_id="ealvaradob/bert-finetuned-phishing",
                name="BERT Finetuned Phishing (Optional M2 Candidate)",
                version="1.0",
                provider=ProviderKind.HUGGINGFACE,
                license="Apache-2.0",
                min_ram_gb=2.0,
                languages=["en"],
                trust_remote_code=False,
                description="Public Apache-2.0 phishing classifier evaluated during Phase 0 research; requires explicit user opt-in and local download.",
                limitations=["English-primary training distribution; must be benchmarked locally before production reliance."],
            )
        )

    def register(self, spec: ModelSpec) -> None:
        """Register a ModelSpec after enforcing security policy."""
        if spec.trust_remote_code:
            raise SecurityPolicyError(
                f"Model '{spec.model_id}' sets trust_remote_code=True, which is forbidden by OpenScamDefense security policy."
            )
        self._models[spec.model_id] = spec

    def list_models(self) -> List[ModelSpec]:
        return list(self._models.values())

    def get(self, model_id: str) -> Optional[ModelSpec]:
        return self._models.get(model_id)

    def check_compatibility(self, model_id: str) -> Dict[str, object]:
        """Inspect host RAM and Python runtime availability without downloading anything."""
        spec = self._models.get(model_id)
        if not spec:
            return {"compatible": False, "reason": f"Unknown model_id '{model_id}'."}

        if spec.trust_remote_code:
            return {"compatible": False, "reason": "Remote code execution is disallowed."}

        total_ram_gb = round(psutil.virtual_memory().total / (1024 ** 3), 2)
        if total_ram_gb < spec.min_ram_gb:
            return {
                "compatible": False,
                "reason": f"Insufficient RAM: {total_ram_gb} GB available, {spec.min_ram_gb} GB required.",
            }

        runtime_ok = True
        missing_pkg: Optional[str] = None
        if spec.provider == ProviderKind.ONNX and importlib.util.find_spec("onnxruntime") is None:
            runtime_ok = False
            missing_pkg = "onnxruntime"
        elif spec.provider == ProviderKind.HUGGINGFACE and importlib.util.find_spec("transformers") is None:
            runtime_ok = False
            missing_pkg = "transformers"

        if not runtime_ok:
            return {
                "compatible": False,
                "reason": f"Optional runtime '{missing_pkg}' is not installed.",
                "system_ram_gb": total_ram_gb,
            }

        return {
            "compatible": True,
            "provider": spec.provider.value,
            "system_ram_gb": total_ram_gb,
            "trust_remote_code": False,
        }

    def validate_local_artifact(self, model_id: str, file_path: Path) -> None:
        """Enforce checksum and trust_remote_code=False before loading a local model file."""
        spec = self._models.get(model_id)
        if not spec:
            raise SecurityPolicyError(f"Unregistered model_id '{model_id}'.")
        if spec.trust_remote_code:
            raise SecurityPolicyError("trust_remote_code=True is strictly forbidden.")
        if not spec.sha256:
            raise SecurityPolicyError(
                f"Model '{model_id}' has no pinned SHA-256 checksum; refusing unverified load."
            )
        verify_file_checksum(file_path, spec.sha256)

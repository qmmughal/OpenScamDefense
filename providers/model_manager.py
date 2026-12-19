"""Unified local AI model hardware detection, operating profiles, and integrity manager."""

from __future__ import annotations

import importlib.util
import shutil
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import psutil
from pydantic import BaseModel, Field

from openscamdefense.providers.base import ProviderKind, SecurityPolicyError
from openscamdefense.providers.registry import ModelRegistry, verify_file_checksum
from openscamdefense.providers.stt.registry import discover_local_stt_backends


APPROVED_MODEL_LICENSES = {
    "Apache-2.0",
    "MIT",
    "BSD-3-Clause",
    "BSD-2-Clause",
}


class OperatingProfile(str, Enum):
    LITE = "lite"
    STANDARD = "standard"
    ADVANCED = "advanced"


class HardwareCapabilities(BaseModel):
    cpu_count: int
    total_ram_gb: float
    available_ram_gb: float
    free_disk_gb: float
    gpu_available: bool
    cuda_available: bool
    accelerator: str
    installed_runtimes: Dict[str, bool]
    stt_backends: Dict[str, bool]
    recommended_profile: OperatingProfile


def detect_hardware_capabilities(cache_dir: Optional[Path] = None) -> HardwareCapabilities:
    """Inspect local CPU, memory, disk, GPU/CUDA, and installed local inference runtimes."""
    mem = psutil.virtual_memory()
    total_ram_gb = round(mem.total / (1024**3), 2)
    available_ram_gb = round(mem.available / (1024**3), 2)
    disk_target = Path(cache_dir) if cache_dir else Path.home()
    probe = disk_target
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    free_disk_gb = round(shutil.disk_usage(probe).free / (1024**3), 2)

    onnx_present = importlib.util.find_spec("onnxruntime") is not None
    transformers_present = importlib.util.find_spec("transformers") is not None
    torch_present = importlib.util.find_spec("torch") is not None
    llama_cpp_present = importlib.util.find_spec("llama_cpp") is not None
    ollama_present = shutil.which("ollama") is not None

    cuda_available = False
    mps_available = False
    if torch_present:
        try:
            import torch  # type: ignore[import-not-found]

            cuda_available = bool(torch.cuda.is_available())
            mps_fn = getattr(getattr(torch, "backends", None), "mps", None)
            if mps_fn is not None and callable(getattr(mps_fn, "is_available", None)):
                mps_available = bool(mps_fn.is_available())
        except (ImportError, OSError, RuntimeError, AttributeError):
            cuda_available = False

    if not cuda_available and onnx_present:
        try:
            import onnxruntime as ort  # type: ignore[import-not-found]

            if "CUDAExecutionProvider" in ort.get_available_providers():
                cuda_available = True
        except (ImportError, OSError, RuntimeError, AttributeError):
            cuda_available = False

    gpu_available = cuda_available or mps_available
    accelerator = "cuda" if cuda_available else ("mps" if mps_available else "cpu")

    stt_list = discover_local_stt_backends()
    stt_map = {st.name: bool(st.available) for st in stt_list}

    if gpu_available and total_ram_gb >= 12.0:
        recommended = OperatingProfile.ADVANCED
    elif total_ram_gb >= 4.0 and (onnx_present or transformers_present):
        recommended = OperatingProfile.STANDARD
    else:
        recommended = OperatingProfile.LITE

    return HardwareCapabilities(
        cpu_count=psutil.cpu_count(logical=True) or 1,
        total_ram_gb=total_ram_gb,
        available_ram_gb=available_ram_gb,
        free_disk_gb=free_disk_gb,
        gpu_available=gpu_available,
        cuda_available=cuda_available,
        accelerator=accelerator,
        installed_runtimes={
            "rules_only": True,
            "onnxruntime": onnx_present,
            "transformers": transformers_present,
            "torch": torch_present,
            "llama_cpp": llama_cpp_present,
            "ollama_cli": ollama_present,
        },
        stt_backends=stt_map,
        recommended_profile=recommended,
    )


class ProfileSpec(BaseModel):
    profile: OperatingProfile
    title: str
    max_ram_budget_gb: float
    enabled_capabilities: List[str]
    offline_capable: bool = True


_PROFILE_CATALOG: Dict[OperatingProfile, ProfileSpec] = {
    OperatingProfile.LITE: ProfileSpec(
        profile=OperatingProfile.LITE,
        title="LITE (Rules & Compact CPU Models)",
        max_ram_budget_gb=1.0,
        enabled_capabilities=[
            "Canonical cross-platform text/URL/country rules",
            "Compact local TF/Naive Bayes baseline",
            "Offline PSL & Unicode confusable detection",
        ],
    ),
    OperatingProfile.STANDARD: ProfileSpec(
        profile=OperatingProfile.STANDARD,
        title="STANDARD (Multilingual ONNX, OCR & Local STT)",
        max_ram_budget_gb=4.0,
        enabled_capabilities=[
            "All LITE protections",
            "Quantized INT8 ONNX text classifiers",
            "Offline RapidOCR & OpenCV visual phishing geometry",
            "Local Whisper/faster-whisper STT (when installed)",
        ],
    ),
    OperatingProfile.ADVANCED: ProfileSpec(
        profile=OperatingProfile.ADVANCED,
        title="ADVANCED (Local LLMs, Vision & GPU Acceleration)",
        max_ram_budget_gb=16.0,
        enabled_capabilities=[
            "All STANDARD protections",
            "Local Ollama / llama.cpp reasoning advisors",
            "CUDA / MPS GPU inference & batch processing",
        ],
    ),
}


class LocalModelManager:
    """Consent-gated, license-checked, hardware-aware local model lifecycle manager."""

    def __init__(self, registry: Optional[ModelRegistry] = None) -> None:
        self.registry = registry or ModelRegistry()

    def hardware_snapshot(self) -> HardwareCapabilities:
        return detect_hardware_capabilities(cache_dir=self.registry.cache_dir)

    def list_profiles(self) -> List[ProfileSpec]:
        return list(_PROFILE_CATALOG.values())

    def select_models_for_profile(
        self,
        profile: OperatingProfile,
        hardware: Optional[HardwareCapabilities] = None,
    ) -> List[Dict[str, Any]]:
        hw = hardware or self.hardware_snapshot()
        specs = self.registry.list_models()
        compatible = []
        for spec in specs:
            if spec.min_ram_gb > hw.total_ram_gb:
                continue
            if profile == OperatingProfile.LITE and spec.provider != ProviderKind.RULE_ONLY:
                continue
            if profile == OperatingProfile.STANDARD and spec.provider in {
                ProviderKind.OLLAMA,
            }:
                continue
            compatible.append(
                {
                    "model_id": spec.model_id,
                    "name": spec.name,
                    "provider": spec.provider.value,
                    "license": spec.license,
                    "min_ram_gb": spec.min_ram_gb,
                    "trust_remote_code": spec.trust_remote_code,
                    "license_approved": spec.license in APPROVED_MODEL_LICENSES,
                }
            )
        return compatible

    def stage_verified_artifact(
        self,
        *,
        model_id: str,
        license_id: str,
        expected_sha256: str,
        fetcher: Callable[[Path], bytes],
        allow_download: bool = False,
        trust_remote_code: bool = False,
    ) -> Path:
        """Download or copy a local model ONLY with explicit consent, approved license, trust_remote_code=False, and SHA-256 verification."""
        if trust_remote_code:
            raise SecurityPolicyError("trust_remote_code=True is strictly forbidden by OpenScamDefense.")
        if not allow_download:
            raise PermissionError("Explicit user download consent (allow_download=True) is required.")
        if license_id not in APPROVED_MODEL_LICENSES:
            raise SecurityPolicyError(f"Unapproved model license '{license_id}'.")

        self.registry.cache_dir.mkdir(parents=True, exist_ok=True)
        dest = (self.registry.cache_dir / f"{model_id}.bin").resolve()
        dest.relative_to(self.registry.cache_dir.resolve())
        raw = fetcher(dest)
        dest.write_bytes(raw)
        try:
            verify_file_checksum(dest, expected_sha256)
        except Exception:
            dest.unlink(missing_ok=True)
            raise
        return dest

    def clear_cache(self) -> int:
        if not self.registry.cache_dir.exists():
            return 0
        removed = 0
        for item in self.registry.cache_dir.iterdir():
            if item.is_file():
                item.unlink(missing_ok=True)
                removed += 1
        return removed

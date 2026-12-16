"""Model provider abstractions, model specs, and security exceptions."""

from __future__ import annotations

from abc import ABC, abstractmethod
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class SecurityPolicyError(RuntimeError):
    """Raised when a model load or provider action violates security policy."""


class ChecksumMismatchError(SecurityPolicyError):
    """Raised when a model file fails SHA-256 integrity verification."""


class ProviderKind(str, Enum):
    """Supported model provider backends."""

    RULE_ONLY = "rule_only"
    ONNX = "onnx"
    HUGGINGFACE = "huggingface"
    OLLAMA = "ollama"
    EXTERNAL = "external"


class ModelSpec(BaseModel):
    """Declarative model card and safety metadata for a registered model."""

    model_id: str
    name: str
    version: str
    provider: ProviderKind
    license: str
    sha256: Optional[str] = None
    min_ram_gb: float = 0.5
    languages: List[str] = Field(default_factory=lambda: ["en"])
    trust_remote_code: bool = False
    local_path: Optional[str] = None
    description: str = ""
    limitations: List[str] = Field(default_factory=list)


class ProviderStatus(BaseModel):
    """Runtime availability and configuration status of a provider."""

    name: str
    kind: ProviderKind
    available: bool
    enabled: bool
    active_model: Optional[str] = None
    details: str = ""


class ProviderPrediction(BaseModel):
    """Optional advisory prediction produced by a model provider."""

    provider_name: str
    model_id: str
    advisory_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    label: Optional[str] = None
    rationale: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)


class BaseModelProvider(ABC):
    """Abstract provider interface allowing safe pluggable AI model backends."""

    name: str = "base_provider"
    kind: ProviderKind = ProviderKind.RULE_ONLY

    @abstractmethod
    def status(self) -> ProviderStatus:
        """Report honest availability and configuration status."""

    @abstractmethod
    def predict(self, text: str, metadata: Optional[Dict[str, str]] = None) -> ProviderPrediction:
        """Return an optional advisory risk signal on untrusted input."""

"""Base detector interfaces and shared analysis context."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from openscamdefense.core.models import DetectorResult, InputType


@dataclass(frozen=True)
class AnalysisContext:
    """Immutable sanitized context passed to each detector."""

    input_type: InputType
    raw_text: str = ""
    normalized_text: str = ""
    target_url: Optional[str] = None
    extracted_urls: List[str] = field(default_factory=list)
    language_hint: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseDetector(ABC):
    """Abstract base class implemented by all OpenScamDefense detectors."""

    name: str = "base_detector"
    version: str = "0.1.0"
    supported_inputs: Set[InputType] = {InputType.TEXT, InputType.URL, InputType.COMBINED}

    def supports(self, input_type: InputType) -> bool:
        """Return True if this detector handles the given input_type."""
        return input_type in self.supported_inputs

    @abstractmethod
    def analyze(self, context: AnalysisContext) -> DetectorResult:
        """Inspect the sanitized context and return explainable indicators and evidence."""

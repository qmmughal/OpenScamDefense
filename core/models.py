"""Core data models and schemas for OpenScamDefense."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator


class InputType(str, Enum):
    """Supported input modes for analysis."""

    TEXT = "text"
    URL = "url"
    COMBINED = "combined"
    EMAIL = "email"
    IMAGE = "image"
    QR = "qr"
    AUDIO = "audio"
    CONVERSATION = "conversation"
    DOCUMENT = "document"


class RiskCategory(str, Enum):
    """Risk classification levels. Never uses 'safe' to avoid false guarantees."""

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class ScamCategory(str, Enum):
    """Taxonomy of digital scams, phishing, and impersonation tactics."""

    PHISHING = "phishing"
    FINANCIAL_FRAUD = "financial_fraud"
    EMPLOYMENT_SCAM = "employment_scam"
    ROMANCE_SCAM = "romance_scam"
    CRYPTO_FRAUD = "crypto_fraud"
    FAKE_SHOPPING = "fake_shopping"
    IMPERSONATION = "impersonation"
    SOCIAL_ENGINEERING = "social_engineering"
    SUSPICIOUS_URL = "suspicious_url"
    HOMOGRAPH_IMPERSONATION = "homograph_impersonation"
    PROMPT_INJECTION_ATTEMPT = "prompt_injection_attempt"
    UNKNOWN = "unknown"


class UncertaintyLevel(str, Enum):
    """Confidence uncertainty level for an analysis result."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Severity(str, Enum):
    """Severity of an individual detected indicator."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EvidenceItem(BaseModel):
    """Concrete excerpt or observable artifact supporting a detected indicator."""

    detector: str
    indicator_id: str
    snippet: str = Field(..., max_length=300)
    description: str


class Indicator(BaseModel):
    """Single explainable risk indicator produced by a detector."""

    id: str
    detector: str
    category: ScamCategory
    severity: Severity
    weight: float = Field(..., ge=0.0, le=1.0)
    title: str
    explanation: str
    recommended_action: Optional[str] = None
    correlation_group: Optional[str] = None


class DetectorResult(BaseModel):
    """Output returned by an individual BaseDetector."""

    detector_name: str
    detector_version: str
    indicators: List[Indicator] = Field(default_factory=list)
    evidence: List[EvidenceItem] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    metadata: Dict[str, str] = Field(default_factory=dict)


class UncertaintyAssessment(BaseModel):
    """Explicit assessment of analysis uncertainty and contributing reasons."""

    level: UncertaintyLevel
    reasons: List[str] = Field(default_factory=list)


class AnalysisRequest(BaseModel):
    """Validated user request for scam/phishing analysis."""

    text: Optional[str] = Field(default=None, description="Suspicious message or email body.")
    url: Optional[str] = Field(default=None, description="Suspicious URL (analyzed offline).")
    language_hint: Optional[str] = Field(
        default=None,
        max_length=16,
        description="Optional ISO-639-1 language code hint.",
    )
    save_to_history: bool = Field(
        default=False,
        description="Opt-in flag to persist this result to local SQLite history.",
    )

    @model_validator(mode="after")
    def validate_non_empty(self) -> "AnalysisRequest":
        has_text = bool(self.text and self.text.strip())
        has_url = bool(self.url and self.url.strip())
        if not has_text and not has_url:
            raise ValueError("At least one of 'text' or 'url' must be non-empty.")
        return self


class AnalysisResult(BaseModel):
    """Complete, explainable risk assessment returned to callers."""

    analysis_id: str = Field(default_factory=lambda: f"osd_{uuid4().hex[:16]}")
    input_type: InputType
    risk_category: RiskCategory
    risk_score: float = Field(
        ...,
        ge=0.0,
        le=100.0,
        description="Uncalibrated heuristic risk index (0-100), not a probability.",
    )
    score_interpretation: str
    uncertainty: UncertaintyAssessment
    scam_categories: List[ScamCategory] = Field(default_factory=list)
    indicators: List[Indicator] = Field(default_factory=list)
    supporting_evidence: List[EvidenceItem] = Field(default_factory=list)
    detector_versions: Dict[str, str] = Field(default_factory=dict)
    recommended_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    processing_time_ms: float = Field(..., ge=0.0)
    summary: str
    insufficient_information: bool = False
    category_scores: Dict[str, float] = Field(default_factory=dict)
    detector_availability: Dict[str, str] = Field(default_factory=dict)
    model_failures: List[str] = Field(default_factory=list)
    policy_profile: str = "balanced"


class HistorySummaryItem(BaseModel):
    """Compact summary entry for opt-in local history listing."""

    analysis_id: str
    input_type: InputType
    risk_category: RiskCategory
    risk_score: float
    scam_categories: List[ScamCategory]
    input_preview: str
    analyzed_at: datetime

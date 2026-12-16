"""Versioned OpenScamDefense threat intelligence schema (`osd-intel/v1`) with anti-PII guards."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator, model_validator

from openscamdefense.core.models import ScamCategory

_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_PATTERN = re.compile(r"(?<!\w)\+?\d[\d\s\-().]{7,}\d(?!\w)")
_SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


class IndicatorType(str, Enum):
    """Supported non-personal defensive indicator types."""

    DOMAIN = "domain"
    URL = "url"
    REGEX_PATTERN = "regex_pattern"
    CRYPTO_WALLET = "crypto_wallet"


class VerificationStatus(str, Enum):
    """Moderation and verification lifecycle status."""

    PROVISIONAL = "provisional"
    VERIFIED = "verified"
    DISPUTED = "disputed"
    REVOKED = "revoked"


class ProvenanceMetadata(BaseModel):
    """Origin and accountability metadata for shared defensive indicators."""

    source_id: str = Field(..., min_length=2, max_length=120)
    source_type: str = Field(default="curated_maintainer")
    confidence_note: str = Field(default="Verified defensive indicator")
    signature_algorithm: Optional[str] = Field(default=None, description="e.g., Ed25519")
    signature_b64: Optional[str] = Field(default=None)


class ThreatIndicatorRecord(BaseModel):
    """Privacy-preserving, versioned threat intelligence record interoperable with STIX 2.1."""

    schema_version: str = Field(default="osd-intel/v1", frozen=True)
    indicator_id: str = Field(default_factory=lambda: f"indicator--{uuid4()}")
    indicator_type: IndicatorType
    pattern_value: str = Field(..., min_length=3, max_length=1024)
    scam_category: ScamCategory
    description: str = Field(..., min_length=5, max_length=500)
    verification_status: VerificationStatus = VerificationStatus.PROVISIONAL
    provenance: ProvenanceMetadata
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    valid_from: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    valid_until: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(days=90)
    )
    supersedes_id: Optional[str] = None
    revocation_reason: Optional[str] = None
    tags: List[str] = Field(default_factory=list)

    @field_validator("pattern_value", "description")
    @classmethod
    def reject_pii_leakage(cls, value: str) -> str:
        """Strictly block personal emails, phone numbers, SSNs, or card numbers from shared intel."""
        if _EMAIL_PATTERN.search(value):
            raise ValueError("Shared threat intelligence must not contain email addresses or personal identifiers.")
        if _SSN_PATTERN.search(value):
            raise ValueError("Shared threat intelligence must not contain SSN-like identifiers.")
        if _CARD_PATTERN.search(value):
            raise ValueError("Shared threat intelligence must not contain payment card numbers.")
        if _PHONE_PATTERN.search(value):
            raise ValueError("Shared threat intelligence must not contain phone numbers.")
        return value

    @model_validator(mode="after")
    def validate_lifecycle(self) -> "ThreatIndicatorRecord":
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be strictly later than valid_from.")
        if self.verification_status == VerificationStatus.REVOKED and not self.revocation_reason:
            raise ValueError("Revoked indicators must include a revocation_reason.")
        return self

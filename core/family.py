"""OpenScamFamily: accessible, zero-surveillance family & elderly protection helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.models import AnalysisResult, RiskCategory


class TrustedContact(BaseModel):
    """Voluntary trusted helper configured explicitly by the user."""

    contact_id: str = Field(default_factory=lambda: f"tc_{uuid4().hex[:10]}")
    display_name: str = Field(..., min_length=1, max_length=80)
    relationship: str = Field(default="family", max_length=40)
    preferred_channel: str = Field(default="phone_call", max_length=40)


class FamilyProtectionSettings(BaseModel):
    """Accessibility & voluntary assistance preferences. Hidden surveillance is strictly disallowed."""

    large_text: bool = False
    high_contrast: bool = False
    voice_warnings_enabled: bool = False
    surveillance_enabled: bool = False
    location_tracking_enabled: bool = False
    trusted_contacts: List[TrustedContact] = Field(default_factory=list)

    def model_post_init(self, __context: Any) -> None:
        if self.surveillance_enabled or self.location_tracking_enabled:
            raise ValueError(
                "Privacy invariant: hidden surveillance, mandatory access, and location tracking are forbidden."
            )


def simplify_risk_for_family(result: AnalysisResult) -> Dict[str, Any]:
    """Translate technical indicators into calm, plain-language and voice-ready guidance."""
    if result.risk_category in {RiskCategory.CRITICAL, RiskCategory.HIGH}:
        headline = "STOP AND CHECK BEFORE YOU ACT"
        plain = (
            "This message or link shows strong signs of a scam. Do not click links, "
            "do not pay money, and do not share passwords or one-time codes."
        )
    elif result.risk_category == RiskCategory.MODERATE:
        headline = "BE CAREFUL — VERIFY FIRST"
        plain = (
            "Some details look unusual or rushed. Pause and confirm with the real company "
            "or a trusted family member before responding."
        )
    else:
        headline = "NO OBVIOUS WARNING FOUND — STILL VERIFY"
        plain = (
            "Our offline checks did not spot a known scam sign, but that never guarantees "
            "safety. Still be careful if anyone asks for money, gift cards, or codes."
        )

    simple_reasons = [ind.title for ind in result.indicators[:4]] or [
        "No automatic scam trigger matched this sample."
    ]
    emergency_steps = [
        "1. Hang up or close the message window without replying.",
        "2. Do not tap links, install screen-sharing tools, or buy gift cards.",
        "3. Call your bank or trusted contact using a phone number you already know.",
    ]
    speech_text = (
        f"OpenScamDefense family alert: {headline}. {plain} "
        f"Top step: verify directly before taking any action."
    )
    return {
        "analysis_id": result.analysis_id,
        "risk_category": result.risk_category.value,
        "headline": headline,
        "plain_summary": plain,
        "simple_reasons": simple_reasons,
        "emergency_steps": emergency_steps,
        "speech_text": speech_text,
        "disclaimer": "Low risk never guarantees safety. Trust your instincts and verify out of band.",
    }


def create_voluntary_share_bundle(
    result: AnalysisResult,
    *,
    helper_name: str,
    user_consented: bool,
    include_redacted_preview: bool = False,
) -> Dict[str, Any]:
    """Create a user-initiated shareable summary for a trusted contact (never auto-sent)."""
    if not user_consented:
        raise PermissionError("Sharing a risk report with a trusted contact requires explicit consent.")
    simplified = simplify_risk_for_family(result)
    bundle: Dict[str, Any] = {
        "shared_at": datetime.now(timezone.utc).isoformat(),
        "intended_helper": helper_name,
        "analysis_id": result.analysis_id,
        "risk_category": result.risk_category.value,
        "headline": simplified["headline"],
        "plain_summary": simplified["plain_summary"],
        "reasons": simplified["simple_reasons"],
        "recommended_steps": simplified["emergency_steps"],
    }
    if include_redacted_preview:
        bundle["summary_note"] = result.summary
    return bundle

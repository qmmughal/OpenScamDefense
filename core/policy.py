"""Configurable security policies and threshold profiles for risk classification."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class PolicyProfile(str, Enum):
    """Predefined organizational or personal defensive strictness levels."""

    STRICT = "strict"
    BALANCED = "balanced"
    PERMISSIVE = "permissive"


class SecurityPolicy(BaseModel):
    """Controls score thresholds and correlation damping without ever suppressing critical rules."""

    profile: PolicyProfile = PolicyProfile.BALANCED
    moderate_threshold: float = Field(default=25.0, ge=5.0, le=50.0)
    high_threshold: float = Field(default=55.0, ge=35.0, le=80.0)
    critical_threshold: float = Field(default=80.0, ge=60.0, le=95.0)
    correlation_damping: float = Field(default=0.65, ge=0.1, le=1.0)
    suppress_critical_by_ml: Literal[False] = False

    @classmethod
    def for_profile(cls, profile: PolicyProfile | str) -> "SecurityPolicy":
        p = profile if isinstance(profile, PolicyProfile) else PolicyProfile(str(profile).lower())
        if p == PolicyProfile.STRICT:
            return cls(
                profile=PolicyProfile.STRICT,
                moderate_threshold=20.0,
                high_threshold=45.0,
                critical_threshold=75.0,
                correlation_damping=0.75,
            )
        if p == PolicyProfile.PERMISSIVE:
            return cls(
                profile=PolicyProfile.PERMISSIVE,
                moderate_threshold=35.0,
                high_threshold=65.0,
                critical_threshold=85.0,
                correlation_damping=0.55,
            )
        return cls(profile=PolicyProfile.BALANCED)

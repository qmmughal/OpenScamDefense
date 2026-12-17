"""Deterministic policy enforcement, sensitive-data disclosure guards, and non-overridable approvals."""

from __future__ import annotations

import re
from enum import Enum
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from openscamdefense.core.models import RiskCategory


class GuardAction(str, Enum):
    """Deterministic enforcement disposition for agent inputs and tool calls."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"


class SensitiveDataFinding(BaseModel):
    """Non-secret type classification of potential credential or PII leakage."""

    finding_type: str
    severity: str
    description: str


class GuardToolDecision(BaseModel):
    """Structured response returned by all OpenScamGuard tools."""

    tool: str
    decision: GuardAction
    allowed_to_proceed: bool
    requires_human_approval: bool
    mandatory_approval_reason: Optional[str] = None
    risk_category: RiskCategory
    risk_score: float = Field(..., ge=0.0, le=100.0)
    sensitive_data_detected: bool = False
    sensitive_findings: List[SensitiveDataFinding] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    untrusted_data_isolated: bool = True
    analysis_id: Optional[str] = None
    metadata: Dict[str, object] = Field(default_factory=dict)


class AgentGatewayPolicy(BaseModel):
    """Configurable deterministic policy enforced by OpenScamGuard."""

    approval_threshold: float = Field(default=35.0, ge=0.0, le=100.0)
    block_threshold: float = Field(default=65.0, ge=0.0, le=100.0)
    block_on_sensitive_disclosure: bool = True
    mandatory_approval_action_types: Tuple[str, ...] = (
        "payment",
        "fund_transfer",
        "wire_transfer",
        "crypto_transfer",
        "credential_send",
        "bank_detail_change",
        "remote_access",
        "external_email_send",
        "file_download",
    )


_SENSITIVE_PATTERNS: Tuple[Tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "seed_phrase_or_recovery_key",
        "critical",
        re.compile(
            r"\b(?:seed\s*phrase|recovery\s*phrase|mnemonic\s*phrase|12[- ]word|24[- ]word|private\s*key)\b",
            re.IGNORECASE,
        ),
        "Potential cryptocurrency seed phrase, recovery mnemonic, or private key disclosure.",
    ),
    (
        "one_time_passcode_or_pin",
        "critical",
        re.compile(
            r"\b(?:otp|one[- ]time\s*(?:password|passcode|code)|2fa\s*code|atm\s*pin|mpin|cvv)\b",
            re.IGNORECASE,
        ),
        "Potential one-time passcode, banking PIN, or card verification value.",
    ),
    (
        "password_secret_assignment",
        "high",
        re.compile(
            r"\b(?:password|passwd|passphrase)\s*(?:is|:|=)\s*\S{4,}",
            re.IGNORECASE,
        ),
        "Inline password or passphrase material detected.",
    ),
    (
        "api_token_or_bearer_secret",
        "critical",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b"
        ),
        "API key or personal access token pattern detected.",
    ),
    (
        "payment_card_number",
        "critical",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "Potential payment card number sequence detected.",
    ),
    (
        "government_id_ssn",
        "critical",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "Potential US SSN format identifier detected.",
    ),
)

_MANDATORY_APPROVAL_ACTION_RE = re.compile(
    r"\b(?:pay|payment|transfer|wire|remit|send_money|fund_transfer|crypto_send|sign_transaction|"
    r"approve_token|bank_change|update_iban|credential|password|remote_access|install_remote|"
    r"anydesk|teamviewer|execute_transfer|submit_order)\b",
    re.IGNORECASE,
)


def detect_sensitive_data_disclosure(text: str) -> List[SensitiveDataFinding]:
    """Classify sensitive secrets/credentials inside proposed inputs or tool arguments."""
    if not text:
        return []
    findings: List[SensitiveDataFinding] = []
    seen = set()
    for ftype, severity, pat, desc in _SENSITIVE_PATTERNS:
        if pat.search(text) and ftype not in seen:
            seen.add(ftype)
            findings.append(
                SensitiveDataFinding(
                    finding_type=ftype,
                    severity=severity,
                    description=desc,
                )
            )
    return findings


def requires_mandatory_human_approval(
    action_name: str,
    action_details: str = "",
    policy: Optional[AgentGatewayPolicy] = None,
) -> Optional[str]:
    """Return a mandatory-approval reason if an action is privileged, regardless of AI risk score."""
    active = policy or AgentGatewayPolicy()
    norm_name = (action_name or "").strip().lower().replace("-", "_").replace(" ", "_")
    for cat in active.mandatory_approval_action_types:
        if cat in norm_name:
            return f"Action '{action_name}' falls under mandatory human approval category '{cat}'."
    combined = f"{action_name} {action_details}"
    if _MANDATORY_APPROVAL_ACTION_RE.search(combined):
        return (
            "Proposed action involves financial payment, credential handling, bank-detail change, "
            "or remote-access execution requiring explicit human verification."
        )
    return None

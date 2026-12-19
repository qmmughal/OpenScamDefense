"""OpenScamRecover: guided post-incident recovery assistant (never collects secrets)."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.country_packs import CountryPackRegistry
from openscamdefense.core.security import redact_sensitive_text


class RecoveryPrivacyError(ValueError):
    """Raised if live passwords, OTPs, or recovery seed phrases are pasted into recovery notes."""


class RecoveryScenario(str, Enum):
    SHARED_PASSWORD = "shared_password"  # nosec B105
    SHARED_OTP = "shared_otp"
    SENT_MONEY = "sent_money"
    SHARED_IDENTITY_DOCS = "shared_identity_docs"
    INSTALLED_REMOTE_ACCESS = "installed_remote_access"
    CLICKED_SUSPICIOUS_LINK = "clicked_suspicious_link"
    DOWNLOADED_SUSPICIOUS_FILE = "downloaded_suspicious_file"
    CRYPTOCURRENCY_FRAUD = "cryptocurrency_fraud"


class RecoveryPlan(BaseModel):
    """Prioritized, non-guarantee defensive recovery plan and exportable summary."""

    incident_id: str = Field(default_factory=lambda: f"rec_{uuid4().hex[:12]}")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    scenario: RecoveryScenario
    country_code: Optional[str] = None
    immediate_actions: List[str]
    account_and_bank_steps: List[str]
    evidence_preservation_steps: List[str]
    reporting_resources: List[Dict[str, str]]
    redacted_notes: str = ""
    fund_recovery_disclaimer: str = (
        "No tool or service can guarantee recovery of lost funds. Beware of secondary 'recovery scammers' "
        "charging upfront fees to recover money or cryptocurrency."
    )


_SECRET_GUARD_RE = re.compile(
    r"(?:\b(?:password|passwd|pin|otp|seed\s*phrase|recovery\s*phrase)\s*(?:is|:|=)\s*\S{3,}|"
    r"\b(?:sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{16,})\b)",
    re.IGNORECASE,
)

_SCENARIO_PLAYBOOKS: Dict[RecoveryScenario, Dict[str, List[str]]] = {
    RecoveryScenario.SHARED_PASSWORD: {
        "immediate": [
            "Change the compromised password immediately from a separate clean device.",
            "Sign out all active sessions and enable app-based or hardware 2FA (not SMS if avoidable).",
            "Change passwords on any other account that reused the same password (especially email).",
        ],
        "bank": [
            "Check connected apps, forwarding rules, and recovery phone/email settings for unauthorized edits.",
        ],
    },
    RecoveryScenario.SHARED_OTP: {
        "immediate": [
            "Call your bank or wallet provider's official number on the back of your card right now.",
            "Freeze debit/credit cards and pause outgoing transfers or SIM swaps.",
        ],
        "bank": [
            "Request an account takeover flag and review recent payee additions or device registrations.",
        ],
    },
    RecoveryScenario.SENT_MONEY: {
        "immediate": [
            "Contact your bank, card issuer, or payment app fraud desk immediately to request a recall/chargeback.",
            "Report wire, card, or instant-transfer fraud within minutes — speed strongly affects recall eligibility.",
        ],
        "bank": [
            "Provide transaction IDs, timestamps, beneficiary details, and retain bank case reference numbers.",
        ],
    },
    RecoveryScenario.SHARED_IDENTITY_DOCS: {
        "immediate": [
            "Place a credit freeze or fraud alert with major credit bureaus in your region.",
            "Notify your national ID/passport issuing authority if government ID scans were sent.",
        ],
        "bank": [
            "Notify your primary bank so new loan or SIM applications trigger extra verification.",
        ],
    },
    RecoveryScenario.INSTALLED_REMOTE_ACCESS: {
        "immediate": [
            "Disconnect the device from Wi-Fi / Ethernet immediately.",
            "Uninstall AnyDesk, TeamViewer, UltraViewer, or unknown remote desktop utilities.",
            "Do not log into online banking on that device until scanned offline or cleanly reset.",
        ],
        "bank": [
            "Change banking and email passwords from a separate known-clean phone or computer.",
        ],
    },
    RecoveryScenario.CLICKED_SUSPICIOUS_LINK: {
        "immediate": [
            "Close the browser tab and do not enter credentials or download files.",
            "Clear site cookies/cache for that domain if a login form was touched.",
        ],
        "bank": [
            "If you submitted credentials on the page, follow the Shared Password playbook immediately.",
        ],
    },
    RecoveryScenario.DOWNLOADED_SUSPICIOUS_FILE: {
        "immediate": [
            "Do not open or run the downloaded installer, macro document, or archive.",
            "Delete the file permanently and run a full offline antivirus/EDR scan.",
        ],
        "bank": [
            "If an executable was already launched, isolate the host from the network and rotate credentials from a clean device.",
        ],
    },
    RecoveryScenario.CRYPTOCURRENCY_FRAUD: {
        "immediate": [
            "Revoke suspicious token approvals (e.g., unlimited ERC-20 SetApprovalForAll) from a verified wallet tool.",
            "Create a brand-new wallet with a fresh offline seed phrase and move remaining uncompromised assets out.",
        ],
        "bank": [
            "Report the scammer's public destination address to law enforcement and exchange abuse desks.",
            "Never pay anyone offering 'blockchain recovery' services for a fee.",
        ],
    },
}

_COMMON_EVIDENCE_STEPS = [
    "Save screenshots of messages, caller IDs, profile links, and URLs without replying further.",
    "Preserve transaction hashes, bank reference IDs, and email headers (EML/raw source).",
    "Log dates, times, and amounts while details are fresh before reporting to authorities.",
]


def generate_recovery_plan(
    scenario: str,
    country_code: Optional[str] = None,
    notes: str = "",
) -> RecoveryPlan:
    """Generate a prioritized, verified-resource recovery plan without requesting sensitive secrets."""
    if notes and _SECRET_GUARD_RE.search(notes):
        raise RecoveryPrivacyError(
            "Never enter real passwords, OTP codes, API tokens, or wallet recovery phrases into OpenScamRecover."
        )
    sc = RecoveryScenario(scenario.strip().lower())
    playbook = _SCENARIO_PLAYBOOKS[sc]
    registry = CountryPackRegistry.load()
    resources: List[Dict[str, str]] = []
    norm_country = country_code.strip().upper() if country_code else None
    if norm_country:
        resources = registry.reporting_resources_for(norm_country)

    return RecoveryPlan(
        scenario=sc,
        country_code=norm_country,
        immediate_actions=list(playbook["immediate"]),
        account_and_bank_steps=list(playbook["bank"]),
        evidence_preservation_steps=list(_COMMON_EVIDENCE_STEPS),
        reporting_resources=resources,
        redacted_notes=redact_sensitive_text(notes, max_length=300) if notes else "",
    )


def format_incident_summary_markdown(plan: RecoveryPlan) -> str:
    """Render an exportable zero-secret Markdown summary for bank/police reporting."""
    lines = [
        f"# OpenScamDefense Incident Summary (`{plan.incident_id}`)",
        "",
        f"- **Generated (UTC)**: `{plan.generated_at.isoformat()}`",
        f"- **Scenario**: `{plan.scenario.value}`",
        f"- **Country Context**: `{plan.country_code or 'Unspecified'}`",
        "",
        "## Immediate Protective Steps",
        *[f"1. {step}" for step in plan.immediate_actions],
        "",
        "## Bank / Account Actions",
        *[f"- {step}" for step in plan.account_and_bank_steps],
        "",
        "## Evidence Preservation Checklist",
        *[f"- {step}" for step in plan.evidence_preservation_steps],
    ]
    if plan.reporting_resources:
        lines.extend(["", "## Official Regional Reporting Resources"])
        for res in plan.reporting_resources:
            lines.append(f"- **{res.get('name', '')}**: {res.get('contact', '')} ({res.get('url', '')})")
    lines.extend(["", f"> {plan.fund_recovery_disclaimer}", ""])
    return "\n".join(lines)

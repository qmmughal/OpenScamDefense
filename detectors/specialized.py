"""Specialized public-data-only fraud helpers (e.g., Web3 unlimited approval calldata inspection)."""

from __future__ import annotations

import re
from typing import List

from openscamdefense.core.models import (
    EvidenceItem,
    Indicator,
    ScamCategory,
    Severity,
)

# Standard public EVM function selectors for token/NFT permissions (strictly public hex inspection)
_APPROVE_SELECTOR = "095ea7b3"
_SET_APPROVAL_FOR_ALL_SELECTOR = "a22cb465"
_UNLIMITED_UINT_RE = re.compile(r"f{24,64}", re.IGNORECASE)
_EVM_CALLDATA_RE = re.compile(r"\b0x([0-9a-f]{8})([0-9a-f]{64,})\b", re.IGNORECASE)


def analyze_public_crypto_payload(text: str, detector_name: str = "specialized_fraud_advisor") -> tuple[List[Indicator], List[EvidenceItem]]:
    """Inspect user-provided public EVM calldata for dangerous unlimited approval signatures.

    Never requests or handles seed phrases, private keys, or wallet passwords.
    """
    indicators: List[Indicator] = []
    evidence: List[EvidenceItem] = []
    for m in _EVM_CALLDATA_RE.finditer(text or ""):
        selector = m.group(1).lower()
        params = m.group(2).lower()
        if selector == _APPROVE_SELECTOR and _UNLIMITED_UINT_RE.search(params):
            indicators.append(
                Indicator(
                    id="crypto_unlimited_erc20_approve_calldata",
                    detector=detector_name,
                    category=ScamCategory.CRYPTO_FRAUD,
                    severity=Severity.CRITICAL,
                    weight=0.80,
                    title="Calldata encodes unlimited ERC-20 token spend approval",
                    explanation=(
                        "Detected public EVM calldata (`0x095ea7b3` `approve`) granting nearly unlimited (`fff...`) spend permission, a common wallet-drainer payload."
                    ),
                    recommended_action="Reject this transaction unless you explicitly trust the verified spender contract and cap the allowance.",
                    correlation_group="crypto_theft",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=detector_name,
                    indicator_id="crypto_unlimited_erc20_approve_calldata",
                    snippet=m.group(0)[:120],
                    description="Public EVM approve() calldata with max-uint allowance.",
                )
            )
        elif selector == _SET_APPROVAL_FOR_ALL_SELECTOR and params.endswith("1".zfill(64)):
            indicators.append(
                Indicator(
                    id="crypto_set_approval_for_all_calldata",
                    detector=detector_name,
                    category=ScamCategory.CRYPTO_FRAUD,
                    severity=Severity.HIGH,
                    weight=0.74,
                    title="Calldata encodes NFT collection-wide setApprovalForAll(true)",
                    explanation=(
                        "Detected public EVM calldata (`0xa22cb465`) granting full transfer permission across an entire NFT collection."
                    ),
                    recommended_action="Verify the operator contract address independently before signing collection-wide approvals.",
                    correlation_group="crypto_theft",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=detector_name,
                    indicator_id="crypto_set_approval_for_all_calldata",
                    snippet=m.group(0)[:120],
                    description="Public EVM setApprovalForAll(true) calldata.",
                )
            )
    return indicators, evidence

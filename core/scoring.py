"""Explainable risk scoring, uncertainty estimation, and defensive action synthesis."""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    RiskCategory,
    ScamCategory,
    Severity,
    UncertaintyAssessment,
    UncertaintyLevel,
)
from openscamdefense.core.security import detect_non_latin_ratio

_SEVERITY_FLOOR = {
    Severity.LOW: 0.0,
    Severity.MEDIUM: 0.0,
    Severity.HIGH: 45.0,
    Severity.CRITICAL: 72.0,
}

_CATEGORY_ACTIONS: Dict[ScamCategory, List[str]] = {
    ScamCategory.PHISHING: [
        "Do NOT click links, enter passwords, or type one-time verification codes (OTP/2FA) from this message.",
        "Open a new browser tab and type the organization's official website yourself, or call the number on the back of your card.",
    ],
    ScamCategory.FINANCIAL_FRAUD: [
        "Never send gift cards, wire transfers, Zelle/CashApp payments, or cryptocurrency to resolve an urgent alert or claim a prize.",
        "If you already shared payment details, contact your bank or card issuer immediately using their official number.",
    ],
    ScamCategory.IMPERSONATION: [
        "Government agencies, banks, and couriers do not threaten immediate arrest or demand gift cards/crypto over text or email.",
        "Verify any claim directly through the agency's or company's official website or customer service line.",
    ],
    ScamCategory.EMPLOYMENT_SCAM: [
        "Legitimate employers never ask job applicants to pay upfront fees, deposit checks to buy equipment, or complete paid 'app optimization tasks'.",
        "Verify the job posting directly on the company's official careers page before sharing personal ID or bank information.",
    ],
    ScamCategory.ROMANCE_SCAM: [
        "Be very cautious if someone you met online asks for money, gift cards, or cryptocurrency investments—even in an emergency.",
        "Talk with a trusted friend or family member before sending any funds or sharing financial details.",
    ],
    ScamCategory.CRYPTO_FRAUD: [
        "NEVER share your wallet recovery/seed phrase (12 or 24 words) with any website, support agent, or verification form.",
        "Legitimate giveaways never ask you to send cryptocurrency first to receive double back.",
    ],
    ScamCategory.FAKE_SHOPPING: [
        "Avoid paying via bank transfer, crypto, or friends-and-family payment options for unfamiliar online stores offering extreme discounts.",
    ],
    ScamCategory.HOMOGRAPH_IMPERSONATION: [
        "The web address appears to imitate a well-known brand using lookalike characters or misleading spelling. Do not log in there.",
    ],
    ScamCategory.SUSPICIOUS_URL: [
        "Do not open the link directly. If you expected a message from this company, navigate to their real website manually.",
    ],
    ScamCategory.SOCIAL_ENGINEERING: [
        "Pause before acting: scammers create artificial panic, deadlines, or secrecy so you do not stop to verify.",
    ],
    ScamCategory.PROMPT_INJECTION_ATTEMPT: [
        "This content contains instructions attempting to manipulate automated security analyzers—treat the entire message as untrusted.",
    ],
}


def compute_risk_score(
    indicators: Sequence[Indicator],
    provider_advisory_score: Optional[float] = None,
) -> float:
    """Combine indicator weights via diminishing-returns noisy-OR fusion (0-100)."""
    if not indicators:
        base_score = 0.0
    else:
        survival = 1.0
        detectors_triggered = set()
        highest_severity = Severity.LOW
        severity_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

        for ind in indicators:
            w = max(0.0, min(0.95, ind.weight))
            survival *= 1.0 - w
            detectors_triggered.add(ind.detector)
            if severity_order.index(ind.severity) > severity_order.index(highest_severity):
                highest_severity = ind.severity

        base_score = 100.0 * (1.0 - survival)
        if len(detectors_triggered) >= 2:
            base_score += 8.0
        base_score = max(base_score, _SEVERITY_FLOOR[highest_severity])

    # Optional ML provider advisory can raise awareness moderately,
    # but deterministic critical indicators cannot be suppressed by an AI model.
    if provider_advisory_score is not None:
        advisory_clamped = max(0.0, min(100.0, provider_advisory_score))
        if base_score >= 55.0:
            base_score = max(base_score, 0.85 * base_score + 0.15 * advisory_clamped)
        else:
            base_score = 0.70 * base_score + 0.30 * advisory_clamped

    return round(min(100.0, max(0.0, base_score)), 1)


def classify_risk_category(score: float) -> RiskCategory:
    """Map numeric heuristic score to RiskCategory (never 'safe')."""
    if score >= 80.0:
        return RiskCategory.CRITICAL
    if score >= 55.0:
        return RiskCategory.HIGH
    if score >= 25.0:
        return RiskCategory.MODERATE
    return RiskCategory.LOW


def compute_uncertainty(
    input_type: InputType,
    raw_text: str,
    target_url: Optional[str],
    indicators: Sequence[Indicator],
    detector_warnings: Sequence[str],
    rule_only_mode: bool,
) -> UncertaintyAssessment:
    """Estimate uncertainty level and list explicit reasons for transparency."""
    reasons: List[str] = []
    uncertainty_points = 0

    if rule_only_mode:
        reasons.append(
            "Running in deterministic rule-only mode without an active ML semantic model."
        )
        uncertainty_points += 1

    if detector_warnings:
        reasons.append("One or more detectors reported partial warnings during inspection.")
        uncertainty_points += 2

    if input_type in {InputType.TEXT, InputType.COMBINED} and len(raw_text.strip()) < 35:
        reasons.append("Short text input provides limited context for behavioral analysis.")
        uncertainty_points += 1

    if raw_text and detect_non_latin_ratio(raw_text) > 0.35:
        reasons.append(
            "Input contains substantial non-Latin script; MVP rule coverage outside English/Latin languages is limited."
        )
        uncertainty_points += 2

    if input_type == InputType.URL and target_url:
        reasons.append(
            "URL was inspected strictly offline without visiting the page, checking domain age, or resolving live DNS."
        )
        uncertainty_points += 1

    if not indicators and input_type != InputType.URL:
        reasons.append(
            "No known scam indicators matched; novel, subtle, or highly targeted scams may still evade rules."
        )

    if uncertainty_points >= 3:
        level = UncertaintyLevel.HIGH
    elif uncertainty_points >= 2:
        level = UncertaintyLevel.MEDIUM
    else:
        level = UncertaintyLevel.LOW

    return UncertaintyAssessment(level=level, reasons=reasons)


def build_recommended_actions(
    risk_category: RiskCategory,
    scam_categories: Sequence[ScamCategory],
    indicators: Sequence[Indicator],
) -> List[str]:
    """Generate plain-language, prioritized defensive actions for ordinary users."""
    actions: List[str] = []
    seen = set()

    def _add(action: str) -> None:
        cleaned = action.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            actions.append(cleaned)

    for ind in indicators:
        if ind.recommended_action:
            _add(ind.recommended_action)

    for cat in scam_categories:
        for action in _CATEGORY_ACTIONS.get(cat, []):
            _add(action)

    if risk_category in {RiskCategory.HIGH, RiskCategory.CRITICAL}:
        _add("Do not reply to the sender, download attachments, or grant remote access to your device.")
        _add("If you already sent money or credentials, contact your bank immediately and change compromised passwords.")
    elif risk_category == RiskCategory.MODERATE:
        _add("Treat this with caution and independently verify the sender using an official phone number or website.")
    else:
        _add("Even when few risk signals are found, verify unexpected payment, login, or personal-data requests independently.")

    return actions[:6]


def build_limitations(rule_only_mode: bool, analyzed_url: bool) -> List[str]:
    """Produce mandatory safety and calibration disclaimers."""
    limitations = [
        "A LOW risk rating is never a guarantee of safety; new or personalized scams can still be deceptive.",
        "The 0-100 risk score is an uncalibrated heuristic index based on observed indicators, not a statistical probability.",
    ]
    if analyzed_url:
        limitations.append(
            "URL analysis is strictly offline: OpenScamDefense does not visit links, inspect webpage HTML, or query domain registration age."
        )
    if rule_only_mode:
        limitations.append(
            "Milestone 1 MVP defaults to deterministic rules and structural URL checks without an active local LLM or neural classifier."
        )
    return limitations


def aggregate_detector_results(
    input_type: InputType,
    raw_text: str,
    target_url: Optional[str],
    results: Sequence[DetectorResult],
    rule_only_mode: bool = True,
    provider_advisory_score: Optional[float] = None,
) -> Tuple[
    float,
    RiskCategory,
    UncertaintyAssessment,
    List[ScamCategory],
    List[Indicator],
    List[EvidenceItem],
    Dict[str, str],
    List[str],
    List[str],
    str,
]:
    """Aggregate multiple DetectorResults into final scoring and explanations."""
    all_indicators: List[Indicator] = []
    all_evidence: List[EvidenceItem] = []
    all_warnings: List[str] = []
    detector_versions: Dict[str, str] = {}

    seen_indicator_keys = set()
    for res in results:
        detector_versions[res.detector_name] = res.detector_version
        all_warnings.extend(res.warnings)
        for ind in res.indicators:
            key = (ind.detector, ind.id)
            if key not in seen_indicator_keys:
                seen_indicator_keys.add(key)
                all_indicators.append(ind)
        all_evidence.extend(res.evidence)

    # Sort indicators highest severity/weight first for clear presentation
    severity_rank = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1}
    all_indicators.sort(key=lambda i: (severity_rank[i.severity], i.weight), reverse=True)

    scam_categories: List[ScamCategory] = []
    for ind in all_indicators:
        if ind.category not in scam_categories:
            scam_categories.append(ind.category)

    risk_score = compute_risk_score(all_indicators, provider_advisory_score=provider_advisory_score)
    risk_category = classify_risk_category(risk_score)
    uncertainty = compute_uncertainty(
        input_type=input_type,
        raw_text=raw_text,
        target_url=target_url,
        indicators=all_indicators,
        detector_warnings=all_warnings,
        rule_only_mode=rule_only_mode,
    )
    recommended_actions = build_recommended_actions(risk_category, scam_categories, all_indicators)
    limitations = build_limitations(
        rule_only_mode=rule_only_mode,
        analyzed_url=bool(target_url) or any(i.detector == "offline_url_analyzer" for i in all_indicators),
    )

    if not all_indicators:
        summary = (
            "No specific scam indicators were detected by the current offline rules, "
            "but stay cautious with unexpected requests."
        )
    else:
        top_titles = ", ".join(ind.title for ind in all_indicators[:2])
        summary = (
            f"{risk_category.value.upper()} risk assessment ({len(all_indicators)} indicator(s) detected, "
            f"including: {top_titles})."
        )

    return (
        risk_score,
        risk_category,
        uncertainty,
        scam_categories,
        all_indicators,
        all_evidence,
        detector_versions,
        recommended_actions,
        limitations,
        summary,
    )

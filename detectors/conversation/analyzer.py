"""Multi-turn behavioral scam escalation analyzer (grooming, isolation, coercion, payment shift)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Pattern, Sequence, Tuple
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    RiskCategory,
    ScamCategory,
    Severity,
    UncertaintyAssessment,
)
from openscamdefense.core.policy import SecurityPolicy
from openscamdefense.core.scoring import aggregate_detector_results
from openscamdefense.core.security import extract_urls_safely
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.detectors.conversation.parsers import ConversationMessage, parse_conversation
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector


class ConversationPatternHit(BaseModel):
    """Detected multi-turn behavioral scam pattern across conversation messages."""

    pattern_id: str
    stage: str
    category: ScamCategory
    severity: Severity
    weight: float
    message_indices: List[int] = Field(default_factory=list)
    title: str
    explanation: str
    evidence_excerpt: str


class TimelineEntry(BaseModel):
    """Per-message chronological snapshot inside a conversation timeline."""

    index: int
    sender: str
    timestamp: Optional[str] = None
    channel: str
    risk_score: float
    matched_patterns: List[str] = Field(default_factory=list)
    text_excerpt: str


class EscalationStage(BaseModel):
    """Ordered escalation phase identified across messages."""

    stage: str
    first_seen_index: int
    summary: str


class ConversationAnalysisResult(BaseModel):
    """Complete explainable multi-turn conversation assessment."""

    conversation_id: str = Field(default_factory=lambda: f"conv_{uuid4().hex[:14]}")
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    message_count: int
    detected_channel: str
    risk_category: RiskCategory
    risk_score: float
    score_interpretation: str
    uncertainty: UncertaintyAssessment
    detected_patterns: List[ConversationPatternHit] = Field(default_factory=list)
    escalation_stages: List[EscalationStage] = Field(default_factory=list)
    evidence_timeline: List[TimelineEntry] = Field(default_factory=list)
    scam_categories: List[ScamCategory] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    summary: str


@dataclass(frozen=True)
class _BehaviorRule:
    pattern_id: str
    stage: str
    category: ScamCategory
    severity: Severity
    weight: float
    title: str
    explanation: str
    action: str
    regex: Pattern[str]


def _c(expr: str) -> Pattern[str]:
    return re.compile(expr, re.IGNORECASE)


_BEHAVIOR_RULES: Tuple[_BehaviorRule, ...] = (
    _BehaviorRule(
        pattern_id="conv_gradual_trust_building",
        stage="1_contact_and_rapport",
        category=ScamCategory.SOCIAL_ENGINEERING,
        severity=Severity.MEDIUM,
        weight=0.35,
        title="Rapid rapport building / unsolicited wrong-number pivot",
        explanation="Unsolicited friendly or 'wrong number' openers quickly praising the recipient are commonly used to start long-con trust grooming.",
        action="Stay cautious when unknown contacts steer an accidental message into personal friendship or financial chat.",
        regex=_c(
            r"\b(?:wrong\s+number|sorry\s+to\s+bother|kind\s+soul|meant\s+to\s+meet|destiny|fated\s+to\s+meet|assistant\s+saved\s+the\s+wrong)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_romance_grooming",
        stage="2_emotional_grooming",
        category=ScamCategory.ROMANCE_SCAM,
        severity=Severity.HIGH,
        weight=0.58,
        title="Romance grooming / rapid intimacy cues",
        explanation="Accelerated romantic devotion combined with requests to move to private messaging or keep secrets signals romance grooming.",
        action="Verify the identity independently via live video or shared trusted contacts before forming financial trust.",
        regex=_c(
            r"\b(?:soulmate|my\s+queen|my\s+love|marry\s+you|fall(?:ing)?\s+in\s+love)\b.{0,80}\b(?:telegram|whatsapp|signal|never\s+met|overseas|oil\s+rig|peacekeeping)\b"
            r"|\b(?:move\s+our\s+chat\s+to\s+(?:telegram|whatsapp)|talk\s+privately\s+on\s+(?:telegram|whatsapp))\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_investment_grooming",
        stage="2_financial_grooming",
        category=ScamCategory.CRYPTO_FRAUD,
        severity=Severity.HIGH,
        weight=0.66,
        title="Investment grooming ('pig-butchering') escalation",
        explanation="Mentoring a contact into an exclusive crypto/forex platform—often after claiming an insider relative or small test withdrawal—indicates investment grooming.",
        action="Never deposit money into trading apps or DeFi sites recommended by an online acquaintance.",
        regex=_c(
            r"\b(?:small\s+test\s+profit|withdrew\s+successfully|my\s+(?:uncle|aunt|mentor)|trading\s+node|liquidity\s+mining)\b"
            r"|\b(?:teach\s+you\s+how\s+to\s+trade|exclusive\s+(?:crypto|gold|forex)\s+(?:signal|platform)|deposit\s+more\s+usdt)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_employment_task_escalation",
        stage="2_task_escalation",
        category=ScamCategory.EMPLOYMENT_SCAM,
        severity=Severity.HIGH,
        weight=0.64,
        title="Employment task-scam recharge / commission escalation",
        explanation="Recruiting via chat into simple click/rating tasks and then requiring deposits ('lucky package' / recharge) to unlock wages is an employment task scam.",
        action="Never deposit your own funds to 'reset tasks' or withdraw earned salary.",
        regex=_c(
            r"\b(?:app\s+optimization|hotel\s+rating|complete\s+\d+\s+tasks?|merchant\s+workbench)\b.{0,70}\b(?:commission|usdt|recharge|negative\s+balance|deposit\s+to\s+unlock)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_secrecy_and_isolation",
        stage="3_isolation_and_secrecy",
        category=ScamCategory.SOCIAL_ENGINEERING,
        severity=Severity.HIGH,
        weight=0.65,
        title="Attempt to isolate recipient from trusted contacts or bank",
        explanation="Pressuring the victim not to tell family, friends, or bank staff prevents reality checks and is a strong coercion signal.",
        action="Pause immediately and speak openly with a trusted family member or your bank.",
        regex=_c(
            r"\b(?:don'?t\s+tell\s+(?:your\s+)?(?:family|wife|husband|children|friends|anyone|bank)|keep\s+(?:this|it)\s+(?:strictly\s+)?(?:secret|between\s+us|confidential))\b"
            r"|\b(?:nobody\s+would\s+understand|they\s+will\s+try\s+to\s+stop\s+us)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_emotional_coercion",
        stage="3_coercion",
        category=ScamCategory.SOCIAL_ENGINEERING,
        severity=Severity.HIGH,
        weight=0.60,
        title="Emotional coercion or guilt manipulation",
        explanation="Guilt-tripping or pressuring someone with accusations of distrust when asked to verify is a classic manipulation tactic.",
        action="Do not let guilt override basic verification before sending money or sharing codes.",
        regex=_c(
            r"\b(?:if\s+you\s+(?:really\s+)?(?:loved|cared|trusted)\s+me|prove\s+you\s+trust\s+me|my\s+life\s+depends\s+on\s+you|you\s+don'?t\s+trust\s+me)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_fake_emergency_escalation",
        stage="4_crisis_escalation",
        category=ScamCategory.IMPERSONATION,
        severity=Severity.HIGH,
        weight=0.70,
        title="Sudden emergency crisis demanding rapid funds",
        explanation="Escalate-now crises involving customs holds, hospital bills, arrests, or frozen bank accounts are staged to force panic payments.",
        action="Verify emergencies directly through independent official channels before sending any funds.",
        regex=_c(
            r"\b(?:stuck\s+at\s+(?:customs|the\s+airport)|emergency\s+surgery|arrested\s+at|frozen\s+(?:my|our)\s+account|release\s+me\s+on\s+bail)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_advance_payment_extraction",
        stage="5_payment_extraction",
        category=ScamCategory.FINANCIAL_FRAUD,
        severity=Severity.CRITICAL,
        weight=0.78,
        title="Advance fee, tax/clearance fee, or irreversible payment extraction",
        explanation="Demanding upfront clearance/tax fees, gift cards, or crypto transfers across later conversation turns confirms financial extraction.",
        action="Stop sending funds. Never pay upfront fees or send gift cards/crypto to release money or goods.",
        regex=_c(
            r"\b(?:pay\s+(?:the\s+)?(?:tax|clearance|unlock|gas|withdrawal|upgrade)\s+fee|buy\s+(?:an?\s+)?apple\s+gift\s+card|send\s+(?:usdt|bitcoin)\s+to\s+withdraw)\b"
        ),
    ),
    _BehaviorRule(
        pattern_id="conv_payment_instruction_change",
        stage="5_payment_redirection",
        category=ScamCategory.FINANCIAL_FRAUD,
        severity=Severity.HIGH,
        weight=0.70,
        title="Sudden payment or bank-account instruction change mid-thread",
        explanation="Switching bank accounts, IBANs, or wire details mid-conversation is a common BEC or landlord/vendor hijacking pattern.",
        action="Confirm any changed payment instructions by calling a previously trusted phone number.",
        regex=_c(
            r"\b(?:use\s+(?:this|our)\s+(?:new|updated)\s+(?:bank|iban|account|routing|wallet)|old\s+account\s+is\s+under\s+audit|wire\s+to\s+different\s+beneficiary)\b"
        ),
    ),
)


class ConversationScamAnalyzer:
    """Evaluates multi-turn conversations for cross-message escalation and fraud patterns."""

    name = "conversation_scam_analyzer"
    version = "1.0.0"

    def __init__(self, policy: Optional[SecurityPolicy] = None) -> None:
        self.text_detector = TextScamDetector()
        self.url_detector = OfflineURLDetector()
        self.policy = policy or SecurityPolicy()

    def analyze_messages(
        self,
        messages: Sequence[ConversationMessage],
        language_hint: Optional[str] = None,
    ) -> ConversationAnalysisResult:
        if not messages:
            return ConversationAnalysisResult(
                message_count=0,
                detected_channel="empty",
                risk_category=RiskCategory.LOW,
                risk_score=0.0,
                score_interpretation="Uncalibrated heuristic risk index (0-100), NOT a calibrated probability.",
                uncertainty=UncertaintyAssessment(
                    level="high",
                    reasons=["No conversation messages were provided to analyze."],
                ),
                limitations=[
                    "OpenScamDefense cannot determine a person's intentions with certainty.",
                    "A LOW risk rating is never a guarantee of safety.",
                ],
                summary="No conversation messages found.",
            )

        pattern_hits: List[ConversationPatternHit] = []
        pattern_indices: Dict[str, List[int]] = {}
        pattern_excerpt: Dict[str, str] = {}
        pattern_meta: Dict[str, _BehaviorRule] = {}

        all_turn_indicators: List[Indicator] = []
        all_turn_evidence: List[EvidenceItem] = []
        timeline: List[TimelineEntry] = []

        for msg in messages:
            urls = extract_urls_safely(msg.text)
            ctx = AnalysisContext(
                input_type=InputType.CONVERSATION,
                raw_text=msg.text,
                normalized_text=" ".join(msg.text.split()),
                extracted_urls=urls,
                language_hint=language_hint,
            )
            t_res = self.text_detector.analyze(ctx)
            u_res = self.url_detector.analyze(ctx)

            turn_patterns: List[str] = [ind.id for ind in t_res.indicators] + [
                ind.id for ind in u_res.indicators
            ]
            turn_inds = [*t_res.indicators, *u_res.indicators]

            for rule in _BEHAVIOR_RULES:
                m = rule.regex.search(msg.text)
                if m:
                    pattern_indices.setdefault(rule.pattern_id, []).append(msg.index)
                    pattern_excerpt.setdefault(rule.pattern_id, m.group(0)[:200])
                    pattern_meta[rule.pattern_id] = rule
                    turn_patterns.append(rule.pattern_id)
                    turn_inds.append(
                        Indicator(
                            id=rule.pattern_id,
                            detector=self.name,
                            category=rule.category,
                            severity=rule.severity,
                            weight=rule.weight,
                            title=rule.title,
                            explanation=rule.explanation,
                            recommended_action=rule.action,
                            correlation_group=rule.stage,
                        )
                    )

            all_turn_indicators.extend(turn_inds)
            all_turn_evidence.extend(t_res.evidence)
            all_turn_evidence.extend(u_res.evidence)

            # Individual turn risk preview
            turn_agg = aggregate_detector_results(
                InputType.TEXT,
                msg.text,
                None,
                [
                    DetectorResult(
                        detector_name=self.name,
                        detector_version=self.version,
                        indicators=turn_inds,
                    )
                ],
                policy=self.policy,
            )
            timeline.append(
                TimelineEntry(
                    index=msg.index,
                    sender=msg.sender,
                    timestamp=msg.timestamp,
                    channel=msg.channel,
                    risk_score=turn_agg[0],
                    matched_patterns=list(dict.fromkeys(turn_patterns)),
                    text_excerpt=msg.text[:160],
                )
            )

        escalation_stages: List[EscalationStage] = []
        for pid, rule in pattern_meta.items():
            idxs = pattern_indices[pid]
            hit = ConversationPatternHit(
                pattern_id=pid,
                stage=rule.stage,
                category=rule.category,
                severity=rule.severity,
                weight=rule.weight,
                message_indices=idxs,
                title=rule.title,
                explanation=rule.explanation,
                evidence_excerpt=pattern_excerpt[pid],
            )
            pattern_hits.append(hit)
            all_turn_evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id=pid,
                    snippet=pattern_excerpt[pid][:240],
                    description=rule.title,
                )
            )
            escalation_stages.append(
                EscalationStage(
                    stage=rule.stage,
                    first_seen_index=min(idxs),
                    summary=f"Turn {min(idxs) + 1}: {rule.title}",
                )
            )

        escalation_stages.sort(key=lambda s: (s.first_seen_index, s.stage))

        # Multi-stage progression bonus indicator if >=2 distinct escalation stages appear chronologically
        distinct_stages = {s.stage for s in escalation_stages}
        if len(distinct_stages) >= 2:
            all_turn_indicators.append(
                Indicator(
                    id="conv_multi_stage_escalation",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.HIGH,
                    weight=0.62,
                    title="Multi-stage behavioral scam escalation across turns",
                    explanation=(
                        f"Conversation progresses across {len(distinct_stages)} distinct manipulation stages "
                        f"({', '.join(s.stage for s in escalation_stages)})."
                    ),
                    recommended_action="Step back, verify independently outside this conversation, and consult someone you trust.",
                    correlation_group="multi_stage_trajectory",
                )
            )

        full_text = "\n".join(m.text for m in messages)
        (
            risk_score,
            risk_category,
            uncertainty,
            scam_categories,
            _dedup_inds,
            _dedup_ev,
            _versions,
            recommended_actions,
            limitations,
            _summary,
            _insuff,
            _cat_scores,
        ) = aggregate_detector_results(
            input_type=InputType.CONVERSATION,
            raw_text=full_text,
            target_url=None,
            results=[
                DetectorResult(
                    detector_name=self.name,
                    detector_version=self.version,
                    indicators=all_turn_indicators,
                    evidence=all_turn_evidence,
                )
            ],
            policy=self.policy,
        )

        # Mandatory safety limitation regarding intent
        intent_limitation = (
            "OpenScamDefense analyzes textual and behavioral risk patterns only; it cannot determine "
            "a person's true identity or internal intentions with certainty."
        )
        if intent_limitation not in limitations:
            limitations = [intent_limitation, *limitations]

        channel = messages[0].channel
        if pattern_hits:
            summary = (
                f"{risk_category.value.upper()} conversation risk across {len(messages)} messages "
                f"({len(escalation_stages)} stage cue(s): {', '.join(s.stage for s in escalation_stages[:3])})."
            )
        else:
            summary = (
                f"{risk_category.value.upper()} conversation risk across {len(messages)} messages "
                f"(no multi-turn scam escalation patterns matched)."
            )

        return ConversationAnalysisResult(
            message_count=len(messages),
            detected_channel=channel,
            risk_category=risk_category,
            risk_score=risk_score,
            score_interpretation="Uncalibrated heuristic risk index (0-100), NOT a calibrated probability.",
            uncertainty=uncertainty,
            detected_patterns=pattern_hits,
            escalation_stages=escalation_stages,
            evidence_timeline=timeline,
            scam_categories=scam_categories,
            recommended_actions=recommended_actions,
            limitations=limitations,
            summary=summary,
        )

    def analyze_raw(
        self,
        raw_content: str,
        format_hint: str = "auto",
        language_hint: Optional[str] = None,
    ) -> ConversationAnalysisResult:
        messages = parse_conversation(raw_content, format_hint=format_hint)
        return self.analyze_messages(messages, language_hint=language_hint)

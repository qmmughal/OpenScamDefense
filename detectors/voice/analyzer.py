"""Voice & Voicemail Scam Shield fusing STT, AudioScamDetector, ConversationScamAnalyzer, and acoustics."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import List, Optional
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
    UncertaintyLevel,
)
from openscamdefense.core.policy import SecurityPolicy
from openscamdefense.core.scoring import aggregate_detector_results
from openscamdefense.core.security import extract_urls_safely
from openscamdefense.detectors.audio_scam import AudioScamDetector
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.detectors.conversation.analyzer import ConversationScamAnalyzer
from openscamdefense.detectors.conversation.parsers import ConversationMessage
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector
from openscamdefense.providers.audio.antispoof import (
    AudioFormatInfo,
    AudioSpoofAdvisor,
    AudioSpoofAssessment,
    LocalAcousticHeuristicAdvisor,
    validate_audio_bytes,
)
from openscamdefense.providers.stt.registry import (
    TimestampedSTTBackend,
    TranscriptSegment,
)

_VOICE_CLONE_CUES = re.compile(
    r"\b(?:keep\s+this\s+(?:a\s+)?secret\s+from\s+(?:mom|dad|family|bank)|sound(?:s)?\s+strange\s+because\s+of\s+(?:a\s+)?bad\s+signal|my\s+voice\s+is\s+(?:hoarse|hurt)|lawyer\s+will\s+handle\s+the\s+wire|safe[- ]account\s+transfer)\b",
    re.IGNORECASE,
)


class VoiceAnalysisResult(BaseModel):
    """Explainable voice/call scam assessment."""

    voice_analysis_id: str = Field(default_factory=lambda: f"voice_{uuid4().hex[:14]}")
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    audio_format: Optional[AudioFormatInfo] = None
    transcript_segments: List[TranscriptSegment] = Field(default_factory=list)
    full_transcript: str = ""
    spoof_advisory: Optional[AudioSpoofAssessment] = None
    risk_category: RiskCategory
    risk_score: float
    score_interpretation: str
    uncertainty: UncertaintyAssessment
    scam_categories: List[ScamCategory] = Field(default_factory=list)
    indicators: List[Indicator] = Field(default_factory=list)
    supporting_evidence: List[EvidenceItem] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    summary: str


class VoiceShieldAnalyzer:
    """Combines bounded multi-format audio checks, optional STT, voice-clone advisories, and conversation rules."""

    name = "voice_shield_analyzer"
    version = "1.0.0"

    def __init__(self, policy: Optional[SecurityPolicy] = None) -> None:
        self.policy = policy or SecurityPolicy()
        self.audio_detector = AudioScamDetector()
        self.text_detector = TextScamDetector()
        self.url_detector = OfflineURLDetector()
        self.conversation_analyzer = ConversationScamAnalyzer(policy=self.policy)
        self.spoof_advisor: AudioSpoofAdvisor = LocalAcousticHeuristicAdvisor()

    def analyze_voice(
        self,
        audio_bytes: Optional[bytes] = None,
        transcript: str = "",
        stt_backend: Optional[TimestampedSTTBackend] = None,
        allow_stt_download: bool = False,
        language_hint: Optional[str] = None,
    ) -> VoiceAnalysisResult:
        if not audio_bytes and not transcript.strip():
            raise ValueError("Provide audio_bytes, transcript, or both.")

        fmt_info: Optional[AudioFormatInfo] = None
        spoof_advisory: Optional[AudioSpoofAssessment] = None
        segments: List[TranscriptSegment] = []
        warnings: List[str] = []

        if audio_bytes:
            fmt_info = validate_audio_bytes(audio_bytes)
            spoof_advisory = self.spoof_advisor.assess(audio_bytes, fmt_info)
            if stt_backend is not None and stt_backend.is_available():
                suffix = ".wav" if fmt_info.format_name == "WAV" else f".{fmt_info.format_name.lower().split('/')[0]}"
                segments = stt_backend.transcribe_bytes(
                    audio_bytes,
                    suffix=suffix,
                    language=language_hint,
                    allow_download=allow_stt_download,
                )
            elif not transcript.strip():
                warnings.append(
                    "Local STT backend unavailable or omitted; analyzing audio metadata and acoustic signals only."
                )

        seg_text = " ".join(s.text for s in segments if s.text.strip()).strip()
        combined_text = "\n".join(p for p in [transcript.strip(), seg_text] if p).strip()

        extracted_urls = extract_urls_safely(combined_text) if combined_text else []
        ctx = AnalysisContext(
            input_type=InputType.AUDIO,
            raw_text=combined_text,
            normalized_text=" ".join(combined_text.split()),
            extracted_urls=extracted_urls,
            language_hint=language_hint,
        )

        detector_results: List[DetectorResult] = [
            self.audio_detector.analyze(ctx),
            self.text_detector.analyze(ctx),
            self.url_detector.analyze(ctx),
        ]

        extra_inds: List[Indicator] = []
        extra_ev: List[EvidenceItem] = []

        if combined_text:
            m = _VOICE_CLONE_CUES.search(combined_text)
            if m:
                extra_inds.append(
                    Indicator(
                        id="voice_clone_impersonation_cues",
                        detector=self.name,
                        category=ScamCategory.IMPERSONATION,
                        severity=Severity.HIGH,
                        weight=0.68,
                        title="Emergency / voice-cloning impersonation script cues",
                        explanation=(
                            "Matches excuses frequently paired with cloned voices (distorted signal, injured voice, secrecy, or immediate third-party wire)."
                        ),
                        recommended_action="Hang up and verify by calling your loved one on a known trusted number or asking a shared family safe-word.",
                        correlation_group="voice_impersonation",
                    )
                )
                extra_ev.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id="voice_clone_impersonation_cues",
                        snippet=m.group(0)[:200],
                        description="Voice impersonation secrecy/signal excuse.",
                    )
                )

        # Conversation-level analysis over timestamped segments or dialogue turns
        if len(segments) >= 2:
            conv_msgs = [
                ConversationMessage(
                    index=idx,
                    sender=s.speaker or f"speaker_{idx % 2 + 1}",
                    text=s.text,
                    timestamp=f"{s.start_sec}s-{s.end_sec}s",
                    channel="voice_stt",
                )
                for idx, s in enumerate(segments)
            ]
            conv_res = self.conversation_analyzer.analyze_messages(conv_msgs, language_hint=language_hint)
            for hit in conv_res.detected_patterns:
                extra_inds.append(
                    Indicator(
                        id=hit.pattern_id,
                        detector=self.name,
                        category=hit.category,
                        severity=hit.severity,
                        weight=hit.weight,
                        title=hit.title,
                        explanation=hit.explanation,
                        correlation_group=hit.stage,
                    )
                )

        if spoof_advisory and spoof_advisory.anomaly_detected:
            extra_inds.append(
                Indicator(
                    id="voice_acoustic_spoof_advisory",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.LOW,
                    weight=0.22,
                    title="Advisory: unusual acoustic flatness or clipping",
                    explanation=spoof_advisory.explanation,
                    recommended_action="Hang up and call back directly on a trusted number.",
                    correlation_group="acoustic_advisory",
                )
            )
            extra_ev.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="voice_acoustic_spoof_advisory",
                    snippet=str(spoof_advisory.metrics)[:200],
                    description="Advisory acoustic metrics.",
                )
            )

        detector_results.append(
            DetectorResult(
                detector_name=self.name,
                detector_version=self.version,
                indicators=extra_inds,
                evidence=extra_ev,
                warnings=warnings,
            )
        )

        (
            risk_score,
            risk_category,
            uncertainty,
            scam_categories,
            all_inds,
            all_ev,
            _versions,
            actions,
            limitations,
            summary,
            _insuff,
            _cat_scores,
        ) = aggregate_detector_results(
            input_type=InputType.AUDIO,
            raw_text=combined_text,
            target_url=None,
            results=detector_results,
            policy=self.policy,
        )

        if warnings and uncertainty.level == UncertaintyLevel.LOW:
            uncertainty.level = UncertaintyLevel.MEDIUM

        clone_disclaimer = (
            "Deepfake and acoustic indicators are advisory signals only and NEVER prove a caller's identity or authenticity."
        )
        if clone_disclaimer not in limitations:
            limitations = [clone_disclaimer, *limitations]

        return VoiceAnalysisResult(
            audio_format=fmt_info,
            transcript_segments=segments,
            full_transcript=combined_text,
            spoof_advisory=spoof_advisory,
            risk_category=risk_category,
            risk_score=risk_score,
            score_interpretation="Uncalibrated heuristic risk index (0-100), NOT a calibrated probability.",
            uncertainty=uncertainty,
            scam_categories=scam_categories,
            indicators=all_inds,
            supporting_evidence=all_ev,
            recommended_actions=actions,
            limitations=limitations,
            summary=summary,
        )

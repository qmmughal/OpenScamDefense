"""Offline phone/voicemail scam transcript analyzer, WAV bounds, and acoustic heuristics."""

from __future__ import annotations

import io
import re
import wave
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import numpy as np

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

MAX_AUDIO_BYTES = 15 * 1024 * 1024  # 15 MB cap
MAX_WAV_DURATION_SECONDS = 600.0  # 10 minutes cap


class AudioValidationError(ValueError):
    """Raised when an audio payload exceeds size/duration or format bounds."""


class STTBackend(ABC):
    """Pluggable local speech-to-text backend."""

    name: str = "base_stt"

    @abstractmethod
    def is_available(self) -> bool:
        pass

    @abstractmethod
    def transcribe_wav(self, wav_bytes: bytes) -> str:
        pass


class UnavailableSTTBackend(STTBackend):
    name = "unavailable"

    def is_available(self) -> bool:
        return False

    def transcribe_wav(self, wav_bytes: bytes) -> str:
        return ""


class CallableSTTBackend(STTBackend):
    """Testing/integration adapter wrapping a caller-supplied speech-to-text callable."""

    def __init__(self, fn: Callable[[bytes], str], name: str = "callable_stt") -> None:
        self._fn = fn
        self.name = name

    def is_available(self) -> bool:
        return True

    def transcribe_wav(self, wav_bytes: bytes) -> str:
        return self._fn(wav_bytes) or ""


@dataclass
class AudioInspectionInfo:
    duration_seconds: float
    sample_rate: int
    channels: int
    transcript: str
    stt_backend: str
    warnings: List[str]
    acoustic_metrics: Dict[str, float]


def inspect_wav_acoustic_signals(
    frames_bytes: bytes,
    sample_width: int,
    channels: int,
) -> Dict[str, float]:
    """Compute basic offline acoustic/signal metrics on PCM WAV audio."""
    if not frames_bytes or sample_width not in {1, 2}:
        return {}
    dtype = np.uint8 if sample_width == 1 else np.int16
    samples = np.frombuffer(frames_bytes, dtype=dtype).astype(np.float32)
    if sample_width == 1:
        samples = (samples - 128.0) / 128.0
    else:
        samples = samples / 32768.0
    if channels > 1 and len(samples) >= channels:
        samples = samples.reshape(-1, channels).mean(axis=1)
    if samples.size == 0:
        return {}

    rms = float(np.sqrt(np.mean(samples ** 2)))
    silence_ratio = float(np.mean(np.abs(samples) < 0.005))
    clipping_ratio = float(np.mean(np.abs(samples) >= 0.99))

    # Zero-crossing rate variability across 256-sample frames
    frame_len = 256
    n_frames = len(samples) // frame_len
    zcr_std = 0.0
    if n_frames >= 4:
        framed = samples[: n_frames * frame_len].reshape(n_frames, frame_len)
        signs = np.signbit(framed)
        zcrs = np.mean(signs[:, 1:] != signs[:, :-1], axis=1)
        zcr_std = float(np.std(zcrs))

    return {
        "rms_energy": round(rms, 5),
        "silence_ratio": round(silence_ratio, 4),
        "clipping_ratio": round(clipping_ratio, 4),
        "zcr_std": round(zcr_std, 5),
    }


def inspect_wav_offline(
    wav_bytes: bytes,
    stt_backend: Optional[STTBackend] = None,
) -> AudioInspectionInfo:
    """Validate WAV header bounds safely offline, extract acoustic metrics, and run optional STT."""
    if not wav_bytes or len(wav_bytes) > MAX_AUDIO_BYTES:
        raise AudioValidationError("Audio payload must be non-empty and <= 15 MB.")
    if not (wav_bytes.startswith(b"RIFF") and b"WAVE" in wav_bytes[:16]):
        raise AudioValidationError("Only uncompressed RIFF/WAV audio is supported for offline inspection.")

    try:
        with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
            frames = wf.getnframes()
            rate = wf.getframerate()
            channels = wf.getnchannels()
            sample_width = wf.getsampwidth()
            if rate <= 0:
                raise AudioValidationError("Invalid WAV sample rate.")
            duration = frames / float(rate)
            if duration > MAX_WAV_DURATION_SECONDS:
                raise AudioValidationError("Audio duration exceeds 10-minute safety cap.")
            raw_frames = wf.readframes(frames)
    except AudioValidationError:
        raise
    except Exception as exc:
        raise AudioValidationError(f"Malformed WAV file: {type(exc).__name__}") from exc

    acoustic_metrics = inspect_wav_acoustic_signals(raw_frames, sample_width, channels)
    backend = stt_backend or UnavailableSTTBackend()
    warnings: List[str] = []
    transcript = ""
    if backend.is_available():
        transcript = backend.transcribe_wav(wav_bytes).strip()
    else:
        warnings.append(
            "Local speech-to-text (STT) is not installed; audio was inspected structurally and acoustically without transcription."
        )

    return AudioInspectionInfo(
        duration_seconds=round(duration, 2),
        sample_rate=rate,
        channels=channels,
        transcript=transcript,
        stt_backend=backend.name,
        warnings=warnings,
        acoustic_metrics=acoustic_metrics,
    )


_VOICE_SCAM_RULES: Tuple[Tuple[str, ScamCategory, Severity, float, str, str, str], ...] = (
    (
        "voice_crypto_atm_instruction",
        ScamCategory.FINANCIAL_FRAUD,
        Severity.CRITICAL,
        0.80,
        "Instruction to deposit cash into a Bitcoin/crypto ATM",
        "Callers instructing victims to withdraw cash and deposit it into a Bitcoin ATM are running a classic phone extortion or impersonation scam.",
        r"\b(?:stay\s+on\s+the\s+line|do\s+not\s+hang\s+up)\b.{0,80}\b(?:bitcoin\s+atm|crypto\s+atm|qr\s+code\s+at\s+the\s+kiosk)\b|\b(?:deposit|feed|insert)\s+(?:the\s+)?cash\s+(?:into|at)\s+(?:a\s+)?(?:bitcoin|crypto)\s+atm\b",
    ),
    (
        "voice_grandparent_bail_emergency",
        ScamCategory.IMPERSONATION,
        Severity.HIGH,
        0.72,
        "Urgent family emergency / bail money caller pattern",
        "Voice-cloning and grandparent scams impersonate distressed relatives or lawyers demanding secret bail or hospital cash.",
        r"\b(?:grandma|grandpa|mom|dad)\b.{0,70}\b(?:in\s+jail|car\s+accident|bail\s+money|courier\s+will\s+pick\s+up)\b.{0,60}\b(?:don'?t\s+tell|keep\s+this\s+quiet|cash|gift\s+card)\b",
    ),
    (
        "voice_caller_secrecy_bank_coaching",
        ScamCategory.SOCIAL_ENGINEERING,
        Severity.HIGH,
        0.66,
        "Caller coaches victim to lie to bank teller",
        "Legitimate officials never tell you to lie to your bank teller about why you are withdrawing cash.",
        r"\b(?:tell\s+the\s+(?:bank\s+)?teller|if\s+the\s+bank\s+asks)\b.{0,55}\b(?:home\s+renovation|buying\s+a\s+car|family\s+gift|do\s+not\s+mention)\b",
    ),
)


class AudioScamDetector(BaseDetector):
    """Analyzes phone/voicemail transcripts and WAV acoustic heuristics for voice-scam indicators."""

    name = "audio_scam_detector"
    version = "1.1.0"
    supported_inputs = {InputType.AUDIO}

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        text = context.normalized_text or context.raw_text or ""
        audio_info: Optional[AudioInspectionInfo] = context.metadata.get("audio_info")  # type: ignore[assignment]
        warnings = list(audio_info.warnings) if audio_info else []

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        for ind_id, cat, sev, weight, title, explanation, expr in _VOICE_SCAM_RULES:
            m = re.search(expr, text, re.IGNORECASE)
            if m:
                indicators.append(
                    Indicator(
                        id=ind_id,
                        detector=self.name,
                        category=cat,
                        severity=sev,
                        weight=weight,
                        title=title,
                        explanation=explanation,
                        recommended_action="Hang up immediately and call your family member or bank using a trusted saved phone number.",
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id=ind_id,
                        snippet=m.group(0)[:240],
                        description=title,
                    )
                )

        # Explicitly advisory acoustic anomaly signal (low-weight, never presented as definitive deepfake proof)
        if audio_info and audio_info.acoustic_metrics:
            metrics = audio_info.acoustic_metrics
            if metrics.get("rms_energy", 0.0) > 0.02 and (
                metrics.get("clipping_ratio", 0.0) > 0.15 or metrics.get("zcr_std", 1.0) < 0.002
            ):
                indicators.append(
                    Indicator(
                        id="audio_acoustic_anomaly_advisory",
                        detector=self.name,
                        category=ScamCategory.SOCIAL_ENGINEERING,
                        severity=Severity.LOW,
                        weight=0.18,
                        title="Advisory: unusual audio waveform clipping or tonal flatness",
                        explanation=(
                            "Basic waveform statistics detected extreme clipping or unusually uniform zero-crossing behavior. "
                            "This is NOT a definitive AI voice-clone detector, only an advisory signal to verify the caller."
                        ),
                        recommended_action="Verify unexpected callers by hanging up and calling back on a known trusted number.",
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id="audio_acoustic_anomaly_advisory",
                        snippet=f"rms={metrics.get('rms_energy')}, clip={metrics.get('clipping_ratio')}, zcr_std={metrics.get('zcr_std')}",
                        description="Heuristic PCM WAV signal measurements.",
                    )
                )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
            warnings=warnings,
        )

"""Audio format magic-byte verification and advisory voice-manipulation/deepfake checks."""

from __future__ import annotations

import io
import wave
from abc import ABC, abstractmethod
from typing import Dict, Literal, Optional

import numpy as np
from pydantic import BaseModel, Field

from openscamdefense.detectors.audio_scam import inspect_wav_acoustic_signals

MAX_VOICE_BYTES = 25 * 1024 * 1024  # 25 MB upload bound

AASISTResearchSpec: Dict[str, str] = {
    "model_family": "AASIST / ASVspoof2019-compatible anti-spoofing graph attention network",
    "license": "MIT (clovaai/aasist reference architecture)",
    "training_scope": "ASVspoof 2019 Logical Access (English read speech, synthetic TTS/VC attacks)",
    "known_limitations": (
        "Laboratory anti-spoofing models degrade under telephony codec compression (AMR/G.711), "
        "background noise, non-English accents, and unseen cloning architectures. Advisory only."
    ),
}


class VoiceValidationError(ValueError):
    """Raised when an audio payload fails format magic-byte or size bounds."""


class AudioFormatInfo(BaseModel):
    """Validated audio container summary extracted without external decoders."""

    format_name: str
    size_bytes: int
    duration_seconds: Optional[float] = None
    sample_rate: Optional[int] = None
    channels: Optional[int] = None


class AudioSpoofAssessment(BaseModel):
    """Research-advisory voice spoofing indicator. NEVER certifies authenticity or identity."""

    advisor_name: str
    advisory_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    anomaly_detected: bool = False
    is_proof_of_authenticity: Literal[False] = False
    metrics: Dict[str, float] = Field(default_factory=dict)
    explanation: str
    limitations: str = (
        "Deepfake and acoustic indicators are advisory research signals only; "
        "low anomaly scores NEVER prove a caller's identity or voice authenticity."
    )


def validate_audio_bytes(audio_bytes: bytes) -> AudioFormatInfo:
    """Validate audio magic bytes (WAV, MP3, M4A/MP4, OGG) and size cap offline."""
    if not audio_bytes or len(audio_bytes) > MAX_VOICE_BYTES:
        raise VoiceValidationError("Audio payload must be non-empty and <= 25 MB.")

    head = audio_bytes[:16]
    if head.startswith(b"RIFF") and b"WAVE" in head:
        try:
            with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
                rate = wf.getframerate()
                frames = wf.getnframes()
                channels = wf.getnchannels()
                dur = round(frames / float(rate), 2) if rate > 0 else None
                return AudioFormatInfo(
                    format_name="WAV",
                    size_bytes=len(audio_bytes),
                    duration_seconds=dur,
                    sample_rate=rate,
                    channels=channels,
                )
        except Exception as exc:
            raise VoiceValidationError(f"Malformed WAV header: {type(exc).__name__}") from exc

    if head.startswith(b"ID3") or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0):
        return AudioFormatInfo(format_name="MP3", size_bytes=len(audio_bytes))

    if len(head) >= 12 and head[4:8] == b"ftyp":
        return AudioFormatInfo(format_name="M4A/MP4", size_bytes=len(audio_bytes))

    if head.startswith(b"OggS"):
        return AudioFormatInfo(format_name="OGG", size_bytes=len(audio_bytes))

    raise VoiceValidationError(
        "Unsupported audio format. Supported offline formats: WAV, MP3, M4A/MP4, OGG."
    )


class AudioSpoofAdvisor(ABC):
    """Pluggable interface for local acoustic / anti-spoof research advisors."""

    name: str = "base_audio_advisor"

    @abstractmethod
    def assess(self, audio_bytes: bytes, fmt: AudioFormatInfo) -> AudioSpoofAssessment:
        pass


class LocalAcousticHeuristicAdvisor(AudioSpoofAdvisor):
    """Zero-download waveform & FFT spectral-flatness advisory analyzer on PCM WAV audio."""

    name = "local_acoustic_heuristic"

    def assess(self, audio_bytes: bytes, fmt: AudioFormatInfo) -> AudioSpoofAssessment:
        if fmt.format_name != "WAV":
            return AudioSpoofAssessment(
                advisor_name=self.name,
                advisory_risk_score=0.0,
                anomaly_detected=False,
                explanation=(
                    f"{fmt.format_name} compressed container validated; uncompressed PCM waveform metrics "
                    "and AASIST-style spectral checks were skipped without transcoding."
                ),
            )

        with wave.open(io.BytesIO(audio_bytes), "rb") as wf:
            sw = wf.getsampwidth()
            ch = wf.getnchannels()
            raw = wf.readframes(wf.getnframes())

        metrics = inspect_wav_acoustic_signals(raw, sw, ch)
        if sw in {1, 2} and raw:
            arr = np.frombuffer(raw, dtype=np.uint8 if sw == 1 else np.int16).astype(np.float32)
            arr = (arr - 128.0) / 128.0 if sw == 1 else arr / 32768.0
            if ch > 1 and len(arr) >= ch:
                arr = arr.reshape(-1, ch).mean(axis=1)
            if len(arr) >= 512:
                windowed = arr[: min(len(arr), 16_384)]
                mag = np.abs(np.fft.rfft(windowed)) + 1e-8
                # High-band energy collapse (>70% Nyquist) can reflect low-bandwidth vocoder synthesis or heavy telephony compression
                cutoff = int(len(mag) * 0.7)
                hf_ratio = float(np.sum(mag[cutoff:]) / np.sum(mag))
                metrics["hf_energy_ratio"] = round(hf_ratio, 5)

        rms = metrics.get("rms_energy", 0.0)
        clip = metrics.get("clipping_ratio", 0.0)
        zcr_std = metrics.get("zcr_std", 1.0)
        hf_ratio = metrics.get("hf_energy_ratio", 0.1)

        flagged = rms > 0.015 and (clip > 0.15 or zcr_std < 0.002 or hf_ratio < 0.0005)
        score = 22.0 if flagged else 0.0
        explanation = (
            "Advisory acoustic signal anomalies detected (flat ZCR/spectral cutoff or clipping). "
            "Could reflect telephony codecs, synthetic speech, or post-processing."
            if flagged
            else "No gross PCM waveform anomalies detected. Always verify unexpected callers directly."
        )
        return AudioSpoofAssessment(
            advisor_name=self.name,
            advisory_risk_score=score,
            anomaly_detected=flagged,
            metrics=metrics,
            explanation=explanation,
        )

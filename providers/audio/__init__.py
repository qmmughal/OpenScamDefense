"""Multi-format audio validation and research-audited deepfake/anti-spoofing advisors."""

from openscamdefense.providers.audio.antispoof import (
    AASISTResearchSpec,
    AudioFormatInfo,
    AudioSpoofAdvisor,
    AudioSpoofAssessment,
    LocalAcousticHeuristicAdvisor,
    MAX_VOICE_BYTES,
    VoiceValidationError,
    validate_audio_bytes,
)

__all__ = [
    "AASISTResearchSpec",
    "AudioFormatInfo",
    "AudioSpoofAdvisor",
    "AudioSpoofAssessment",
    "LocalAcousticHeuristicAdvisor",
    "MAX_VOICE_BYTES",
    "VoiceValidationError",
    "validate_audio_bytes",
]

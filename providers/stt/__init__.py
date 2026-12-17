"""Local speech-to-text provider abstractions and consent-gated discovery."""

from openscamdefense.providers.stt.registry import (
    CallableTimestampedSTTBackend,
    ConsentRequiredError,
    FasterWhisperSTTBackend,
    OpenAIWhisperSTTBackend,
    STTBackendSpec,
    TimestampedSTTBackend,
    TranscriptSegment,
    WhisperCppSTTBackend,
    discover_local_stt_backends,
)

__all__ = [
    "CallableTimestampedSTTBackend",
    "ConsentRequiredError",
    "FasterWhisperSTTBackend",
    "OpenAIWhisperSTTBackend",
    "STTBackendSpec",
    "TimestampedSTTBackend",
    "TranscriptSegment",
    "WhisperCppSTTBackend",
    "discover_local_stt_backends",
]

"""Local timestamped speech-to-text adapters with explicit download consent."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess  # nosec B404 - invokes user-installed local whisper.cpp binary with shell=False
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Callable, List, Optional

from pydantic import BaseModel, Field


class ConsentRequiredError(PermissionError):
    """Raised when loading or downloading an STT model without explicit user consent."""


class TranscriptSegment(BaseModel):
    """Timestamped local speech-to-text segment."""

    start_sec: float = 0.0
    end_sec: float = 0.0
    text: str
    speaker: Optional[str] = None
    language: Optional[str] = None


class STTBackendSpec(BaseModel):
    """Discovery report for a local STT engine."""

    name: str
    license: str
    available: bool
    hardware: str
    requires_explicit_download: bool = True
    notes: str = ""


class TimestampedSTTBackend(ABC):
    """Offline timestamped STT adapter."""

    name: str = "base_timestamped_stt"
    license: str = "MIT"

    @abstractmethod
    def is_available(self) -> bool:
        pass

    @abstractmethod
    def transcribe_bytes(
        self,
        audio_bytes: bytes,
        suffix: str = ".wav",
        language: Optional[str] = None,
        allow_download: bool = False,
    ) -> List[TranscriptSegment]:
        pass


class CallableTimestampedSTTBackend(TimestampedSTTBackend):
    """Testing or custom integration adapter wrapping a user-provided transcriber."""

    def __init__(
        self,
        fn: Callable[[bytes, Optional[str]], List[TranscriptSegment]],
        name: str = "callable_timestamped_stt",
    ) -> None:
        self._fn = fn
        self.name = name

    def is_available(self) -> bool:
        return True

    def transcribe_bytes(
        self,
        audio_bytes: bytes,
        suffix: str = ".wav",
        language: Optional[str] = None,
        allow_download: bool = False,
    ) -> List[TranscriptSegment]:
        return list(self._fn(audio_bytes, language))


class FasterWhisperSTTBackend(TimestampedSTTBackend):
    """faster-whisper local CPU/CUDA adapter (MIT license)."""

    name = "faster_whisper"
    license = "MIT"

    def __init__(self, model_size: str = "base", device: str = "auto", compute_type: str = "int8") -> None:
        self.model_size = model_size
        self.device = device
        self.compute_type = compute_type

    def is_available(self) -> bool:
        return importlib.util.find_spec("faster_whisper") is not None

    def transcribe_bytes(
        self,
        audio_bytes: bytes,
        suffix: str = ".wav",
        language: Optional[str] = None,
        allow_download: bool = False,
    ) -> List[TranscriptSegment]:
        if not allow_download:
            raise ConsentRequiredError(
                "STT model download/load requires explicit allow_download=True approval."
            )
        from faster_whisper import WhisperModel  # type: ignore[import-not-found]

        with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tf:
            tf.write(audio_bytes)
            tf.flush()
            model = WhisperModel(
                self.model_size,
                device="cpu" if self.device == "auto" else self.device,
                compute_type=self.compute_type,
                local_files_only=not allow_download,
            )
            segments_iter, info = model.transcribe(tf.name, language=language)
            detected_lang = getattr(info, "language", language)
            return [
                TranscriptSegment(
                    start_sec=round(float(seg.start), 2),
                    end_sec=round(float(seg.end), 2),
                    text=str(seg.text).strip(),
                    language=detected_lang,
                )
                for seg in segments_iter
                if str(seg.text).strip()
            ]


class OpenAIWhisperSTTBackend(TimestampedSTTBackend):
    """Local OpenAI Whisper Python adapter (MIT license)."""

    name = "openai_whisper"
    license = "MIT"

    def __init__(self, model_size: str = "base") -> None:
        self.model_size = model_size

    def is_available(self) -> bool:
        return importlib.util.find_spec("whisper") is not None

    def transcribe_bytes(
        self,
        audio_bytes: bytes,
        suffix: str = ".wav",
        language: Optional[str] = None,
        allow_download: bool = False,
    ) -> List[TranscriptSegment]:
        if not allow_download:
            raise ConsentRequiredError(
                "Whisper model download/load requires explicit allow_download=True approval."
            )
        import whisper  # type: ignore[import-not-found]

        with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tf:
            tf.write(audio_bytes)
            tf.flush()
            model = whisper.load_model(self.model_size)
            out = model.transcribe(tf.name, language=language)
            return [
                TranscriptSegment(
                    start_sec=round(float(seg.get("start", 0.0)), 2),
                    end_sec=round(float(seg.get("end", 0.0)), 2),
                    text=str(seg.get("text", "")).strip(),
                    language=out.get("language", language),
                )
                for seg in out.get("segments", [])
                if str(seg.get("text", "")).strip()
            ]


class WhisperCppSTTBackend(TimestampedSTTBackend):
    """Local whisper.cpp CLI binary adapter (MIT license, zero Python torch dependency)."""

    name = "whisper_cpp"
    license = "MIT"

    def __init__(self, binary_name: str = "whisper-cli", model_path: Optional[Path] = None) -> None:
        self.binary_name = binary_name
        self.model_path = model_path

    def is_available(self) -> bool:
        return shutil.which(self.binary_name) is not None and (
            self.model_path is None or self.model_path.exists()
        )

    def transcribe_bytes(
        self,
        audio_bytes: bytes,
        suffix: str = ".wav",
        language: Optional[str] = None,
        allow_download: bool = False,
    ) -> List[TranscriptSegment]:
        bin_path = shutil.which(self.binary_name)
        if not bin_path or not self.model_path or not self.model_path.exists():
            raise RuntimeError("whisper.cpp binary or local GGML model path is not available.")
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tf:
            tf.write(audio_bytes)
            tf.flush()
            cmd = [bin_path, "-m", str(self.model_path), "-f", tf.name, "-nt"]
            if language:
                cmd.extend(["-l", language])
            proc = subprocess.run(  # nosec B603 - validated PATH binary, shell=False
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
                check=True,
            )
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            return [
                TranscriptSegment(start_sec=0.0, end_sec=0.0, text=ln, language=language)
                for ln in lines
            ]


def discover_local_stt_backends() -> List[STTBackendSpec]:
    """Discover installed local speech-to-text engines without triggering downloads."""
    return [
        STTBackendSpec(
            name="faster_whisper",
            license="MIT",
            available=FasterWhisperSTTBackend().is_available(),
            hardware="CPU (CTranslate2 int8) / optional CUDA",
            notes="Fast quantized CTranslate2 Whisper runtime; models require explicit download consent.",
        ),
        STTBackendSpec(
            name="openai_whisper",
            license="MIT",
            available=OpenAIWhisperSTTBackend().is_available(),
            hardware="CPU / optional CUDA via PyTorch",
            notes="Reference Whisper PyTorch runtime.",
        ),
        STTBackendSpec(
            name="whisper_cpp",
            license="MIT",
            available=WhisperCppSTTBackend().is_available(),
            hardware="CPU / Metal / Vulkan / CUDA native C++",
            notes="Checks for local `whisper-cli` binary on PATH with local GGML weights.",
        ),
    ]

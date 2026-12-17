"""Offline drag-and-drop file inspection across documents, emails, images/QR, WAV audio, and text."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional, Set

from openscamdefense.core.pipeline import DetectionPipeline

MAX_DROP_FILE_BYTES = 25 * 1024 * 1024
SUPPORTED_EXTENSIONS: Set[str] = {
    ".txt",
    ".log",
    ".eml",
    ".pdf",
    ".docx",
    ".xlsx",
    ".png",
    ".jpg",
    ".jpeg",
    ".wav",
}


class DragDropFileInspector:
    """Safely routes dropped local files through bounded offline OpenScamDefense pipelines."""

    def __init__(self, pipeline: Optional[DetectionPipeline] = None) -> None:
        self._pipeline = pipeline or DetectionPipeline()

    def inspect_file(
        self,
        file_path: Path,
        *,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> Any:
        target = Path(file_path).resolve()
        if not target.exists() or not target.is_file():
            raise FileNotFoundError(f"Dropped file not found: {file_path}")
        ext = target.suffix.lower()
        if ext not in SUPPORTED_EXTENSIONS:
            raise ValueError(f"Unsupported dropped file extension '{ext}'.")
        size = target.stat().st_size
        if size <= 0 or size > MAX_DROP_FILE_BYTES:
            raise ValueError(f"Dropped file size {size} violates bounds (1B .. {MAX_DROP_FILE_BYTES}B).")

        raw_bytes = target.read_bytes()
        if ext in {".pdf", ".docx", ".xlsx"}:
            return self._pipeline.analyze_document(
                raw_bytes, filename=target.name, language_hint=language_hint
            )
        if ext == ".eml":
            return self._pipeline.analyze_email(
                raw_bytes, language_hint=language_hint, save_to_history=save_to_history
            )
        if ext in {".png", ".jpg", ".jpeg"}:
            return self._pipeline.analyze_image(
                raw_bytes, language_hint=language_hint, save_to_history=save_to_history
            )
        if ext == ".wav":
            return self._pipeline.analyze_wav_audio(raw_bytes, save_to_history=save_to_history)
        text = raw_bytes.decode("utf-8", errors="replace")
        return self._pipeline.analyze_text(
            text, language_hint=language_hint, save_to_history=save_to_history
        )

"""User-triggered or explicitly opted-in clipboard analysis (zero background surveillance)."""

from __future__ import annotations

from typing import Optional

from openscamdefense.core.models import AnalysisRequest, AnalysisResult
from openscamdefense.core.pipeline import DetectionPipeline


class ManualClipboardScanner:
    """Analyzes clipboard content strictly upon explicit user action or explicit opt-in."""

    def __init__(self, pipeline: Optional[DetectionPipeline] = None) -> None:
        self._pipeline = pipeline or DetectionPipeline()
        self.clipboard_opt_in: bool = False

    def set_opt_in(self, enabled: bool) -> None:
        self.clipboard_opt_in = bool(enabled)

    def scan_clipboard(
        self,
        clipboard_text: str,
        *,
        user_triggered: bool = False,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> AnalysisResult:
        """Analyze provided clipboard text only if user_triggered or clipboard_opt_in is True."""
        if not user_triggered and not self.clipboard_opt_in:
            raise PermissionError(
                "Passive background clipboard monitoring is forbidden; user trigger or explicit opt-in required."
            )
        cleaned = (clipboard_text or "").strip()
        if not cleaned:
            raise ValueError("Clipboard content is empty.")
        if cleaned.lower().startswith(("http://", "https://", "www.", "hxxp://", "hxxps://")) and " " not in cleaned:
            return self._pipeline.analyze(
                AnalysisRequest(url=cleaned, language_hint=language_hint, save_to_history=save_to_history)
            )
        return self._pipeline.analyze(
            AnalysisRequest(text=cleaned, language_hint=language_hint, save_to_history=save_to_history)
        )

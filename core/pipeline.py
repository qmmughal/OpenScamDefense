"""Orchestration pipeline coordinating sanitization, detectors, scoring, and optional storage."""

from __future__ import annotations

import time
from typing import List, Optional, Sequence

from openscamdefense.core.models import (
    AnalysisRequest,
    AnalysisResult,
    DetectorResult,
    InputType,
)
from openscamdefense.core.scoring import aggregate_detector_results
from openscamdefense.core.security import (
    extract_urls_safely,
    sanitize_text,
    sanitize_url_input,
)
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.detectors.base import AnalysisContext, BaseDetector
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector
from openscamdefense.providers.base import BaseModelProvider, ProviderKind
from openscamdefense.providers.rule_only import RuleOnlyProvider


class DetectionPipeline:
    """Main defensive analysis pipeline for text, URLs, and combined inputs."""

    def __init__(
        self,
        detectors: Optional[Sequence[BaseDetector]] = None,
        provider: Optional[BaseModelProvider] = None,
        store: Optional[SQLiteAnalysisStore] = None,
    ) -> None:
        self.detectors: List[BaseDetector] = (
            list(detectors)
            if detectors is not None
            else [TextScamDetector(), OfflineURLDetector()]
        )
        self.provider: BaseModelProvider = provider or RuleOnlyProvider()
        self.store = store

    def analyze(self, request: AnalysisRequest) -> AnalysisResult:
        """Validate, inspect offline, aggregate risk, and optionally persist to SQLite."""
        started = time.perf_counter()

        has_text = bool(request.text and request.text.strip())
        has_url = bool(request.url and request.url.strip())

        if has_text and has_url:
            input_type = InputType.COMBINED
        elif has_url:
            input_type = InputType.URL
        else:
            input_type = InputType.TEXT

        raw_text = sanitize_text(request.text) if has_text and request.text is not None else ""
        target_url = sanitize_url_input(request.url) if has_url and request.url is not None else None
        extracted_urls = extract_urls_safely(raw_text) if raw_text else []

        context = AnalysisContext(
            input_type=input_type,
            raw_text=raw_text,
            normalized_text=" ".join(raw_text.split()),
            target_url=target_url,
            extracted_urls=extracted_urls,
            language_hint=request.language_hint,
        )

        detector_results: List[DetectorResult] = []
        for detector in self.detectors:
            if not detector.supports(input_type):
                continue
            try:
                detector_results.append(detector.analyze(context))
            except Exception as exc:
                # Isolate detector errors so a plugin crash never breaks the whole analysis
                detector_results.append(
                    DetectorResult(
                        detector_name=detector.name,
                        detector_version=detector.version,
                        warnings=[f"Detector '{detector.name}' failed safely: {type(exc).__name__}"],
                    )
                )

        rule_only_mode = self.provider.kind == ProviderKind.RULE_ONLY
        advisory_score: Optional[float] = None
        if not rule_only_mode and raw_text:
            prediction = self.provider.predict(raw_text)
            if prediction.advisory_score is not None:
                advisory_score = prediction.advisory_score

        (
            risk_score,
            risk_category,
            uncertainty,
            scam_categories,
            indicators,
            supporting_evidence,
            detector_versions,
            recommended_actions,
            limitations,
            summary,
        ) = aggregate_detector_results(
            input_type=input_type,
            raw_text=raw_text,
            target_url=target_url,
            results=detector_results,
            rule_only_mode=rule_only_mode,
            provider_advisory_score=advisory_score,
        )

        detector_versions[f"provider:{self.provider.name}"] = (
            self.provider.status().active_model or "none"
        )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result = AnalysisResult(
            input_type=input_type,
            risk_category=risk_category,
            risk_score=risk_score,
            score_interpretation=(
                "Uncalibrated heuristic risk index (0-100) derived from detected indicators; "
                "NOT a calibrated probability of fraud."
            ),
            uncertainty=uncertainty,
            scam_categories=scam_categories,
            indicators=indicators,
            supporting_evidence=supporting_evidence,
            detector_versions=detector_versions,
            recommended_actions=recommended_actions,
            limitations=limitations,
            processing_time_ms=elapsed_ms,
            summary=summary,
        )

        if request.save_to_history and self.store is not None:
            raw_preview_source = target_url or raw_text
            if target_url and raw_text:
                raw_preview_source = f"{target_url} | {raw_text}"
            self.store.save(result, raw_preview_source)

        return result

    def analyze_text(
        self,
        text: str,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
    ) -> AnalysisResult:
        """Convenience wrapper to analyze a text message or email snippet."""
        return self.analyze(
            AnalysisRequest(
                text=text,
                language_hint=language_hint,
                save_to_history=save_to_history,
            )
        )

    def analyze_url(
        self,
        url: str,
        save_to_history: bool = False,
    ) -> AnalysisResult:
        """Convenience wrapper to analyze a URL strictly offline."""
        return self.analyze(
            AnalysisRequest(
                url=url,
                save_to_history=save_to_history,
            )
        )

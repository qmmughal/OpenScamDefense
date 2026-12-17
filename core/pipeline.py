"""Orchestration pipeline coordinating sanitization, detectors, scoring, and optional storage."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Sequence

from openscamdefense.core.country_packs import CountryPackDetector
from openscamdefense.core.i18n import detect_language_hint, get_localized_caution
from openscamdefense.core.models import (
    AnalysisRequest,
    AnalysisResult,
    DetectorResult,
    InputType,
)
from openscamdefense.core.policy import SecurityPolicy
from openscamdefense.core.scoring import aggregate_detector_results
from openscamdefense.core.security import (
    extract_urls_safely,
    sanitize_text,
    sanitize_url_input,
)
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.detectors.audio_scam import (
    AudioScamDetector,
    STTBackend,
    inspect_wav_offline,
)
from openscamdefense.detectors.base import AnalysisContext, BaseDetector
from openscamdefense.detectors.conversation import (
    ConversationAnalysisResult,
    ConversationScamAnalyzer,
    SQLiteConversationStore,
)
from openscamdefense.detectors.document import DocumentAnalysisResult, DocumentFraudDetector
from openscamdefense.detectors.email_analyzer import EmailDetector, parse_email_offline
from openscamdefense.detectors.qr_and_image import (
    OCRBackend,
    QRAndImageDetector,
    inspect_image_offline,
)
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector
from openscamdefense.detectors.visual import VisualPhishingDetector
from openscamdefense.detectors.voice import VoiceAnalysisResult, VoiceShieldAnalyzer
from openscamdefense.intelligence.federation import LocalIntelDetector
from openscamdefense.intelligence.store import LocalIntelDB
from openscamdefense.providers.base import BaseModelProvider, ProviderKind
from openscamdefense.providers.rule_only import RuleOnlyProvider
from openscamdefense.providers.stt import TimestampedSTTBackend


class DetectionPipeline:
    """Main defensive analysis pipeline for text, URLs, emails, QR/images, and combined inputs."""

    def __init__(
        self,
        detectors: Optional[Sequence[BaseDetector]] = None,
        provider: Optional[BaseModelProvider] = None,
        store: Optional[SQLiteAnalysisStore] = None,
        policy: Optional[SecurityPolicy] = None,
        intel_db: Optional[LocalIntelDB] = None,
        country_codes: Optional[Sequence[str]] = None,
    ) -> None:
        base_detectors: List[BaseDetector] = (
            list(detectors)
            if detectors is not None
            else [
                TextScamDetector(),
                OfflineURLDetector(),
                EmailDetector(),
                QRAndImageDetector(),
                VisualPhishingDetector(),
                AudioScamDetector(),
                CountryPackDetector(country_codes=country_codes),
            ]
        )
        if detectors is None and intel_db is not None:
            base_detectors.append(LocalIntelDetector(intel_db=intel_db))
        self.detectors: List[BaseDetector] = base_detectors
        self.intel_db = intel_db
        self.provider: BaseModelProvider = provider or RuleOnlyProvider()
        self.store = store
        self.policy: SecurityPolicy = policy or SecurityPolicy()
        self.conversation_analyzer = ConversationScamAnalyzer(policy=self.policy)
        self.document_analyzer = DocumentFraudDetector(policy=self.policy)
        self.voice_analyzer = VoiceShieldAnalyzer(policy=self.policy)

    def _run_context(
        self,
        context: AnalysisContext,
        raw_preview_source: str,
        save_to_history: bool,
        started: float,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        detector_results: List[DetectorResult] = []
        detector_availability: Dict[str, str] = {}
        for detector in self.detectors:
            if not detector.supports(context.input_type):
                detector_availability[detector.name] = "not_applicable"
                continue
            try:
                res = detector.analyze(context)
                detector_results.append(res)
                detector_availability[detector.name] = "degraded" if res.warnings else "available"
            except Exception as exc:
                detector_availability[detector.name] = "failed"
                detector_results.append(
                    DetectorResult(
                        detector_name=detector.name,
                        detector_version=detector.version,
                        warnings=[f"Detector '{detector.name}' failed safely: {type(exc).__name__}"],
                    )
                )

        rule_only_mode = self.provider.kind == ProviderKind.RULE_ONLY
        advisory_score: Optional[float] = None
        model_failures: List[str] = []
        if rule_only_mode:
            detector_availability[f"provider:{self.provider.name}"] = "rule_only"
        elif context.raw_text:
            try:
                prediction = self.provider.predict(context.raw_text)
                if prediction.advisory_score is not None:
                    advisory_score = prediction.advisory_score
                detector_availability[f"provider:{self.provider.name}"] = "available"
            except Exception as exc:
                model_failures.append(f"{self.provider.name}:{type(exc).__name__}")
                detector_availability[f"provider:{self.provider.name}"] = "failed"
        else:
            detector_availability[f"provider:{self.provider.name}"] = "not_applicable"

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
            insufficient_information,
            category_scores,
        ) = aggregate_detector_results(
            input_type=context.input_type,
            raw_text=context.raw_text,
            target_url=context.target_url,
            results=detector_results,
            rule_only_mode=rule_only_mode,
            provider_advisory_score=advisory_score,
            policy=self.policy,
            model_failures=model_failures,
        )

        # Add localized defensive tip when non-English text is detected
        if context.raw_text:
            detected_lang = detect_language_hint(context.raw_text, context.language_hint)
            localized_tip = get_localized_caution(detected_lang)
            if localized_tip and localized_tip not in recommended_actions:
                recommended_actions = [localized_tip, *recommended_actions][:6]

        detector_versions[f"provider:{self.provider.name}"] = (
            self.provider.status().active_model or "none"
        )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result = AnalysisResult(
            input_type=context.input_type,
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
            insufficient_information=insufficient_information,
            category_scores=category_scores,
            detector_availability=detector_availability,
            model_failures=model_failures,
            policy_profile=self.policy.profile.value,
        )

        if save_to_history and self.store is not None:
            self.store.save(
                result,
                raw_preview_source,
                owner_id=owner_id,
                tenant_id=tenant_id,
            )

        return result

    def analyze(
        self,
        request: AnalysisRequest,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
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

        raw_preview_source = target_url or raw_text
        if target_url and raw_text:
            raw_preview_source = f"{target_url} | {raw_text}"

        return self._run_context(
            context,
            raw_preview_source,
            request.save_to_history,
            started,
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_text(
        self,
        text: str,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        return self.analyze(
            AnalysisRequest(text=text, language_hint=language_hint, save_to_history=save_to_history),
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_url(
        self,
        url: str,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        return self.analyze(
            AnalysisRequest(url=url, save_to_history=save_to_history),
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_email(
        self,
        raw_email: str | bytes,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        """Parse an RFC 5322 / .eml email strictly offline and inspect headers, body, and links."""
        started = time.perf_counter()
        parsed = parse_email_offline(raw_email)
        raw_text = sanitize_text(parsed.combined_body_text[:49_000]) if parsed.combined_body_text else ""
        text_urls = extract_urls_safely(raw_text)
        combined_urls = list(dict.fromkeys([*parsed.extracted_urls, *text_urls]))[:25]

        context = AnalysisContext(
            input_type=InputType.EMAIL,
            raw_text=raw_text,
            normalized_text=" ".join(raw_text.split()),
            extracted_urls=combined_urls,
            language_hint=language_hint,
            metadata={"parsed_email": parsed},
        )
        preview = f"Subject: {parsed.subject or '(none)'} | From: {parsed.from_addr or '(unknown)'}"
        return self._run_context(
            context,
            preview,
            save_to_history,
            started,
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_conversation(
        self,
        raw_content: str,
        format_hint: str = "auto",
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
        conversation_store: Optional[SQLiteConversationStore] = None,
    ) -> ConversationAnalysisResult:
        """Analyze multi-turn WhatsApp/Telegram/email/SMS/transcript conversations offline."""
        result = self.conversation_analyzer.analyze_raw(
            sanitize_text(raw_content),
            format_hint=format_hint,
            language_hint=language_hint,
        )
        if save_to_history and conversation_store is not None:
            conversation_store.save(result, owner_id=owner_id, tenant_id=tenant_id)
        return result

    def analyze_document(
        self,
        doc_bytes: bytes,
        filename: str = "document",
        language_hint: Optional[str] = None,
    ) -> DocumentAnalysisResult:
        """Analyze PDF, DOCX, or XLSX documents offline without executing macros/scripts."""
        return self.document_analyzer.analyze_bytes(
            doc_bytes=doc_bytes,
            filename=filename,
            language_hint=language_hint,
        )

    def analyze_voice(
        self,
        audio_bytes: Optional[bytes] = None,
        transcript: str = "",
        stt_backend: Optional[TimestampedSTTBackend] = None,
        allow_stt_download: bool = False,
        language_hint: Optional[str] = None,
    ) -> VoiceAnalysisResult:
        """Analyze voice audio (WAV/MP3/M4A/OGG) and/or transcripts with optional local STT."""
        safe_transcript = sanitize_text(transcript) if transcript else ""
        return self.voice_analyzer.analyze_voice(
            audio_bytes=audio_bytes,
            transcript=safe_transcript,
            stt_backend=stt_backend,
            allow_stt_download=allow_stt_download,
            language_hint=language_hint,
        )

    def analyze_image(
        self,
        image_bytes: bytes,
        ocr_backend: Optional[OCRBackend] = None,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        input_type: InputType = InputType.IMAGE,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        """Inspect screenshot/QR image offline via OpenCV QR decoder + optional local OCR."""
        started = time.perf_counter()
        artifacts = inspect_image_offline(image_bytes, ocr_backend=ocr_backend)

        text_parts: List[str] = []
        if artifacts.ocr_text:
            text_parts.append(artifacts.ocr_text)
        for payload in artifacts.qr_payloads:
            text_parts.append(payload)

        combined_text = "\n".join(text_parts).strip()
        raw_text = sanitize_text(combined_text[:49_000]) if combined_text else ""
        extracted_urls = extract_urls_safely(raw_text) if raw_text else []
        for payload in artifacts.qr_payloads:
            if ("://" in payload or payload.lower().startswith("www.")) and payload not in extracted_urls:
                extracted_urls.append(payload)

        context = AnalysisContext(
            input_type=input_type,
            raw_text=raw_text,
            normalized_text=" ".join(raw_text.split()),
            extracted_urls=extracted_urls[:25],
            language_hint=language_hint,
            metadata={"image_artifacts": artifacts, "image_bytes": image_bytes},
        )
        preview = f"Image {artifacts.format_name} ({artifacts.width}x{artifacts.height}), QRs={len(artifacts.qr_payloads)}"
        return self._run_context(
            context,
            preview,
            save_to_history,
            started,
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_conversation(
        self,
        raw_content: str,
        format_hint: str = "auto",
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
        conversation_store: Optional[SQLiteConversationStore] = None,
    ) -> ConversationAnalysisResult:
        """Analyze multi-turn WhatsApp/Telegram/email/SMS/transcript conversations offline."""
        result = self.conversation_analyzer.analyze_raw(
            sanitize_text(raw_content),
            format_hint=format_hint,
            language_hint=language_hint,
        )
        if save_to_history and conversation_store is not None:
            conversation_store.save(result, owner_id=owner_id, tenant_id=tenant_id)
        return result

    def analyze_document(
        self,
        doc_bytes: bytes,
        filename: str = "document",
        language_hint: Optional[str] = None,
    ) -> DocumentAnalysisResult:
        """Analyze PDF, DOCX, or XLSX documents offline without executing macros/scripts."""
        return self.document_analyzer.analyze_bytes(
            doc_bytes=doc_bytes,
            filename=filename,
            language_hint=language_hint,
        )

    def analyze_voice(
        self,
        audio_bytes: Optional[bytes] = None,
        transcript: str = "",
        stt_backend: Optional[TimestampedSTTBackend] = None,
        allow_stt_download: bool = False,
        language_hint: Optional[str] = None,
    ) -> VoiceAnalysisResult:
        """Analyze voice audio (WAV/MP3/M4A/OGG) and/or transcripts with optional local STT."""
        safe_transcript = sanitize_text(transcript) if transcript else ""
        return self.voice_analyzer.analyze_voice(
            audio_bytes=audio_bytes,
            transcript=safe_transcript,
            stt_backend=stt_backend,
            allow_stt_download=allow_stt_download,
            language_hint=language_hint,
        )

    def analyze_qr(
        self,
        image_bytes: bytes,
        save_to_history: bool = False,
    ) -> AnalysisResult:
        """Convenience wrapper targeting QR-focused image inspection."""
        return self.analyze_image(
            image_bytes=image_bytes,
            save_to_history=save_to_history,
            input_type=InputType.QR,
        )

    def analyze_audio_transcript(
        self,
        transcript: str,
        wav_bytes: Optional[bytes] = None,
        stt_backend: Optional[STTBackend] = None,
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> AnalysisResult:
        """Inspect a call/voicemail transcript (and optional bounded WAV audio) offline."""
        started = time.perf_counter()
        audio_info = inspect_wav_offline(wav_bytes, stt_backend=stt_backend) if wav_bytes else None
        combined = transcript.strip()
        if audio_info and audio_info.transcript:
            combined = f"{combined}\n{audio_info.transcript}".strip()

        raw_text = sanitize_text(combined[:49_000]) if combined else ""
        extracted_urls = extract_urls_safely(raw_text) if raw_text else []
        context = AnalysisContext(
            input_type=InputType.AUDIO,
            raw_text=raw_text,
            normalized_text=" ".join(raw_text.split()),
            extracted_urls=extracted_urls,
            language_hint=language_hint,
            metadata={"audio_info": audio_info} if audio_info else {},
        )
        preview = f"Audio transcript ({len(raw_text)} chars)"
        return self._run_context(
            context,
            preview,
            save_to_history,
            started,
            owner_id=owner_id,
            tenant_id=tenant_id,
        )

    def analyze_conversation(
        self,
        raw_content: str,
        format_hint: str = "auto",
        language_hint: Optional[str] = None,
        save_to_history: bool = False,
        owner_id: str = "local",
        tenant_id: str = "default",
        conversation_store: Optional[SQLiteConversationStore] = None,
    ) -> ConversationAnalysisResult:
        """Analyze multi-turn WhatsApp/Telegram/email/SMS/transcript conversations offline."""
        result = self.conversation_analyzer.analyze_raw(
            sanitize_text(raw_content),
            format_hint=format_hint,
            language_hint=language_hint,
        )
        if save_to_history and conversation_store is not None:
            conversation_store.save(result, owner_id=owner_id, tenant_id=tenant_id)
        return result

    def analyze_document(
        self,
        doc_bytes: bytes,
        filename: str = "document",
        language_hint: Optional[str] = None,
    ) -> DocumentAnalysisResult:
        """Analyze PDF, DOCX, or XLSX documents offline without executing macros/scripts."""
        return self.document_analyzer.analyze_bytes(
            doc_bytes=doc_bytes,
            filename=filename,
            language_hint=language_hint,
        )

    def analyze_voice(
        self,
        audio_bytes: Optional[bytes] = None,
        transcript: str = "",
        stt_backend: Optional[TimestampedSTTBackend] = None,
        allow_stt_download: bool = False,
        language_hint: Optional[str] = None,
    ) -> VoiceAnalysisResult:
        """Analyze voice audio (WAV/MP3/M4A/OGG) and/or transcripts with optional local STT."""
        safe_transcript = sanitize_text(transcript) if transcript else ""
        return self.voice_analyzer.analyze_voice(
            audio_bytes=audio_bytes,
            transcript=safe_transcript,
            stt_backend=stt_backend,
            allow_stt_download=allow_stt_download,
            language_hint=language_hint,
        )

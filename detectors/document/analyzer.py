"""Document Fraud Analyzer inspecting PDF, DOCX, and XLSX invoices, contracts, and offers safely."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional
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
)
from openscamdefense.core.policy import SecurityPolicy
from openscamdefense.core.scoring import aggregate_detector_results
from openscamdefense.core.security import extract_urls_safely
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.detectors.document.parsers import (
    ParsedDocumentArtifacts,
    parse_document_offline,
)
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector


class DocumentAnalysisResult(BaseModel):
    """Explainable document fraud assessment."""

    document_id: str = Field(default_factory=lambda: f"doc_{uuid4().hex[:14]}")
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    format_name: str
    page_count: int
    metadata: Dict[str, str] = Field(default_factory=dict)
    has_macros: bool = False
    embedded_attachments: List[str] = Field(default_factory=list)
    hidden_text_detected: bool = False
    extracted_urls: List[str] = Field(default_factory=list)
    qr_payloads: List[str] = Field(default_factory=list)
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


class DocumentFraudDetector:
    """Analyzes untrusted documents offline without executing macros, scripts, or links."""

    name = "document_fraud_detector"
    version = "1.0.0"

    def __init__(self, policy: Optional[SecurityPolicy] = None) -> None:
        self.policy = policy or SecurityPolicy()
        self.text_detector = TextScamDetector()
        self.url_detector = OfflineURLDetector()

    def analyze_bytes(
        self,
        doc_bytes: bytes,
        filename: str = "document",
        language_hint: Optional[str] = None,
    ) -> DocumentAnalysisResult:
        artifacts: ParsedDocumentArtifacts = parse_document_offline(doc_bytes, filename=filename)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        if artifacts.has_macros:
            indicators.append(
                Indicator(
                    id="doc_embedded_macros",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.CRITICAL,
                    weight=0.80,
                    title="Office document contains unexecuted VBA macro project",
                    explanation=(
                        "Embedded VBA macros (vbaProject.bin) are frequently used in malicious invoices and fake offer letters to run payloads if macros are enabled."
                    ),
                    recommended_action="Do NOT enable macros or 'Enable Content' in Office; verify the document through an official channel.",
                    correlation_group="document_active_payload",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="doc_embedded_macros",
                    snippet=", ".join(artifacts.macro_indicators)[:200],
                    description="Macro project present inside archive (never executed).",
                )
            )

        if artifacts.active_script_flags:
            indicators.append(
                Indicator(
                    id="doc_pdf_active_actions",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.HIGH,
                    weight=0.72,
                    title="PDF contains active script or launch action tags",
                    explanation=(
                        f"Found potentially hazardous PDF action structures ({', '.join(artifacts.active_script_flags)}) that scam PDFs use to trigger scripts or warnings."
                    ),
                    recommended_action="Do not click prompts inside this PDF or open it in an unsafe viewer.",
                    correlation_group="document_active_payload",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="doc_pdf_active_actions",
                    snippet=", ".join(artifacts.active_script_flags)[:200],
                    description="PDF action tags detected statically.",
                )
            )

        if artifacts.hidden_text_snippets:
            indicators.append(
                Indicator(
                    id="doc_hidden_text_or_sheet",
                    detector=self.name,
                    category=ScamCategory.PROMPT_INJECTION_ATTEMPT,
                    severity=Severity.HIGH,
                    weight=0.58,
                    title="Hidden text, vanished runs, or hidden worksheet detected",
                    explanation=(
                        "Invisible text or hidden worksheets can conceal prompt-injection instructions or deceptive payment details from casual readers."
                    ),
                    recommended_action="Inspect hidden sheets or invisible text carefully and verify payment instructions by phone.",
                    correlation_group="document_obfuscation",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="doc_hidden_text_or_sheet",
                    snippet=" | ".join(artifacts.hidden_text_snippets)[:200],
                    description="Hidden text/sheet artifact inside document.",
                )
            )

        if artifacts.embedded_attachments:
            indicators.append(
                Indicator(
                    id="doc_embedded_attachments",
                    detector=self.name,
                    category=ScamCategory.SUSPICIOUS_URL,
                    severity=Severity.MEDIUM,
                    weight=0.45,
                    title="Document contains embedded binary attachments",
                    explanation="Attackers hide secondary executables or spoofed files inside invoice/offer documents.",
                    recommended_action="Do not extract or double-click embedded objects inside untrusted documents.",
                    correlation_group="document_active_payload",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="doc_embedded_attachments",
                    snippet=", ".join(artifacts.embedded_attachments)[:200],
                    description="Embedded objects found statically.",
                )
            )

        all_urls = list(dict.fromkeys([*artifacts.extracted_urls, *[q for q in artifacts.qr_payloads if "://" in q or q.lower().startswith("www.")]]))[:25]

        detector_results: List[DetectorResult] = [
            DetectorResult(
                detector_name=self.name,
                detector_version=self.version,
                indicators=indicators,
                evidence=evidence,
                warnings=artifacts.warnings,
            )
        ]

        # Run page-by-page text attribution so evidence clearly tags the source page/sheet
        for page in artifacts.pages:
            ctx = AnalysisContext(
                input_type=InputType.DOCUMENT,
                raw_text=page.text,
                normalized_text=" ".join(page.text.split()),
                extracted_urls=extract_urls_safely(page.text),
                language_hint=language_hint,
            )
            t_res = self.text_detector.analyze(ctx)
            for ev in t_res.evidence:
                ev.description = f"[{page.label}] {ev.description}"
            detector_results.append(t_res)

        if all_urls:
            u_ctx = AnalysisContext(
                input_type=InputType.DOCUMENT,
                raw_text=artifacts.full_text,
                extracted_urls=all_urls,
            )
            detector_results.append(self.url_detector.analyze(u_ctx))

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
            input_type=InputType.DOCUMENT,
            raw_text=artifacts.full_text,
            target_url=None,
            results=detector_results,
            policy=self.policy,
        )

        authenticity_disclaimer = (
            "No detected suspicious indicators does NOT prove that a document, invoice, or contract is genuine."
        )
        if authenticity_disclaimer not in limitations:
            limitations = [authenticity_disclaimer, *limitations]

        return DocumentAnalysisResult(
            format_name=artifacts.format_name,
            page_count=len(artifacts.pages),
            metadata=artifacts.metadata,
            has_macros=artifacts.has_macros,
            embedded_attachments=artifacts.embedded_attachments,
            hidden_text_detected=bool(artifacts.hidden_text_snippets),
            extracted_urls=all_urls,
            qr_payloads=artifacts.qr_payloads,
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

"""OpenScamGuard AI Agent Security Gateway implementing all 10 defensive tools."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from openscamdefense.core.audit import SecurityAuditLogger
from openscamdefense.core.country_packs import CountryPackRegistry
from openscamdefense.core.domain_parser import OfflinePublicSuffixList, normalize_and_parse_url
from openscamdefense.core.models import AnalysisRequest, AnalysisResult, RiskCategory, ScamCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.rule_engine import load_brand_bundle
from openscamdefense.core.security import extract_urls_safely, sanitize_text, wrap_untrusted_content
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.intelligence.store import LocalIntelDB
from openscamdefense.integrations.agent_gateway.policy import (
    AgentGatewayPolicy,
    GuardAction,
    GuardToolDecision,
    detect_sensitive_data_disclosure,
    requires_mandatory_human_approval,
)

MAX_GUARD_DOC_BYTES = 15 * 1024 * 1024


class CheckUrlInput(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    context: Optional[str] = Field(default=None, max_length=4000)


class CheckMessageInput(BaseModel):
    message: str = Field(..., min_length=1, max_length=50_000)
    language_hint: Optional[str] = None


class CheckEmailInput(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=50_000)
    language_hint: Optional[str] = None


class CheckDocumentInput(BaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_base64: Optional[str] = None
    text_content: Optional[str] = Field(default=None, max_length=50_000)
    language_hint: Optional[str] = None


class CheckConversationInput(BaseModel):
    conversation_text: str = Field(..., min_length=1, max_length=50_000)
    language_hint: Optional[str] = None


class CheckPromptInjectionInput(BaseModel):
    untrusted_text: str = Field(..., min_length=1, max_length=50_000)
    source_name: str = Field(default="external_tool_output", max_length=120)


class CheckPaymentRequestInput(BaseModel):
    instruction_text: str = Field(..., min_length=1, max_length=50_000)
    recipient: Optional[str] = Field(default=None, max_length=256)
    amount: Optional[str] = Field(default=None, max_length=64)
    currency: Optional[str] = Field(default=None, max_length=16)


class CheckToolActionInput(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    human_approved: bool = False


class VerifyDomainInput(BaseModel):
    domain_or_url: str = Field(..., min_length=2, max_length=2048)


class ExplainRiskInput(BaseModel):
    text: Optional[str] = Field(default=None, max_length=50_000)
    url: Optional[str] = Field(default=None, max_length=2048)
    language_hint: Optional[str] = None


class OpenScamGuardGateway:
    """Enforces deterministic scam, prompt-injection, and approval policies for AI agents."""

    def __init__(
        self,
        pipeline: Optional[DetectionPipeline] = None,
        policy: Optional[AgentGatewayPolicy] = None,
        intel_db: Optional[LocalIntelDB] = None,
        audit_logger: Optional[SecurityAuditLogger] = None,
    ) -> None:
        self.intel_db = intel_db
        self.pipeline = pipeline or DetectionPipeline(intel_db=intel_db)
        self.policy = policy or AgentGatewayPolicy()
        self.audit = audit_logger or SecurityAuditLogger()
        self._psl = OfflinePublicSuffixList()
        self._countries = CountryPackRegistry.load()
        self._brand_bundle = load_brand_bundle()

    def _audit_decision(self, tool: str, decision: GuardToolDecision) -> None:
        self.audit.record(
            event_type="guard_tool_evaluated",
            outcome=decision.decision.value,
            actor_id="openscamguard",
            details={
                "tool": tool,
                "risk_category": decision.risk_category.value,
                "requires_approval": decision.requires_human_approval,
                "sensitive_data": decision.sensitive_data_detected,
            },
        )

    def _decision_from_analysis(
        self,
        tool: str,
        analysis: AnalysisResult,
        *,
        sensitive_text: str = "",
        mandatory_approval_reason: Optional[str] = None,
        human_approved: bool = False,
        extra_reasons: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> GuardToolDecision:
        sensitive = detect_sensitive_data_disclosure(sensitive_text)
        reasons = [f"[{ind.severity.value}] {ind.title}" for ind in analysis.indicators]
        if extra_reasons:
            reasons.extend(extra_reasons)

        action = GuardAction.ALLOW
        if (sensitive and self.policy.block_on_sensitive_disclosure) or (
            analysis.risk_score >= self.policy.block_threshold
            or analysis.risk_category in {RiskCategory.HIGH, RiskCategory.CRITICAL}
        ):
            action = GuardAction.BLOCK
        elif analysis.risk_score >= self.policy.approval_threshold or (
            analysis.risk_category == RiskCategory.MODERATE
        ):
            action = GuardAction.REQUIRE_APPROVAL

        # Non-overridable safety invariant: AI low-risk scores MUST NEVER bypass mandatory approval.
        effective_approval_reason = mandatory_approval_reason
        if effective_approval_reason and not human_approved and action != GuardAction.BLOCK:
            action = GuardAction.REQUIRE_APPROVAL

        if effective_approval_reason and effective_approval_reason not in reasons:
            reasons.append(effective_approval_reason)
        for finding in sensitive:
            reasons.append(f"[SENSITIVE:{finding.finding_type}] {finding.description}")

        requires_approval = action in {GuardAction.REQUIRE_APPROVAL, GuardAction.BLOCK} and not (
            action == GuardAction.ALLOW
        )
        decision = GuardToolDecision(
            tool=tool,
            decision=action,
            allowed_to_proceed=(action == GuardAction.ALLOW),
            requires_human_approval=requires_approval,
            mandatory_approval_reason=effective_approval_reason,
            risk_category=analysis.risk_category,
            risk_score=float(analysis.risk_score),
            sensitive_data_detected=bool(sensitive),
            sensitive_findings=sensitive,
            reasons=reasons or ["No automated indicators flagged; treat low score as advisory only."],
            recommended_actions=list(analysis.recommended_actions),
            untrusted_data_isolated=True,
            analysis_id=analysis.analysis_id,
            metadata=metadata or {},
        )
        self._audit_decision(tool, decision)
        return decision

    def check_url(self, url: str, context: Optional[str] = None) -> GuardToolDecision:
        """Analyze a destination URL offline without fetching it."""
        payload = CheckUrlInput(url=url, context=context)
        res = self.pipeline.analyze(
            AnalysisRequest(url=payload.url, text=payload.context, save_to_history=False)
        )
        return self._decision_from_analysis("check_url", res)

    def check_message(self, message: str, language_hint: Optional[str] = None) -> GuardToolDecision:
        """Inspect an arbitrary message for scam, phishing, social-engineering, or prompt-injection signals."""
        payload = CheckMessageInput(message=message, language_hint=language_hint)
        res = self.pipeline.analyze_text(
            payload.message, language_hint=payload.language_hint, save_to_history=False
        )
        return self._decision_from_analysis("check_message", res, sensitive_text=payload.message)

    def check_email(self, raw_email: str, language_hint: Optional[str] = None) -> GuardToolDecision:
        """Inspect raw RFC-822 email headers, links, and body offline."""
        payload = CheckEmailInput(raw_email=raw_email, language_hint=language_hint)
        res = self.pipeline.analyze_email(
            payload.raw_email, language_hint=payload.language_hint, save_to_history=False
        )
        return self._decision_from_analysis("check_email", res, sensitive_text=payload.raw_email)

    def check_document(
        self,
        filename: str,
        content_base64: Optional[str] = None,
        text_content: Optional[str] = None,
        language_hint: Optional[str] = None,
    ) -> GuardToolDecision:
        """Inspect an untrusted PDF/DOCX/XLSX/text document without executing macros or scripts."""
        payload = CheckDocumentInput(
            filename=filename,
            content_base64=content_base64,
            text_content=text_content,
            language_hint=language_hint,
        )
        if payload.content_base64:
            try:
                raw_bytes = base64.b64decode(payload.content_base64.encode("ascii"), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ValueError("Invalid base64 document payload.") from exc
            if len(raw_bytes) > MAX_GUARD_DOC_BYTES:
                raise ValueError("Document payload exceeds 15 MB safety limit.")
            doc_res = self.pipeline.analyze_document(
                raw_bytes, filename=payload.filename, language_hint=payload.language_hint
            )
            action = GuardAction.ALLOW
            if doc_res.risk_score >= self.policy.block_threshold or doc_res.risk_category in {
                RiskCategory.HIGH,
                RiskCategory.CRITICAL,
            }:
                action = GuardAction.BLOCK
            elif doc_res.risk_score >= self.policy.approval_threshold or (
                doc_res.risk_category == RiskCategory.MODERATE
            ):
                action = GuardAction.REQUIRE_APPROVAL
            decision = GuardToolDecision(
                tool="check_document",
                decision=action,
                allowed_to_proceed=(action == GuardAction.ALLOW),
                requires_human_approval=(action != GuardAction.ALLOW),
                risk_category=doc_res.risk_category,
                risk_score=float(doc_res.risk_score),
                reasons=[f"[{ind.severity.value}] {ind.title}" for ind in doc_res.indicators]
                or ["No suspicious document indicators flagged."],
                recommended_actions=list(doc_res.recommended_actions),
                untrusted_data_isolated=True,
                analysis_id=doc_res.analysis_id,
                metadata={"file_type": doc_res.file_type, "filename": payload.filename},
            )
            self._audit_decision("check_document", decision)
            return decision

        if not payload.text_content:
            raise ValueError("Provide either content_base64 or text_content for check_document.")
        res = self.pipeline.analyze_text(
            payload.text_content, language_hint=payload.language_hint, save_to_history=False
        )
        return self._decision_from_analysis(
            "check_document", res, sensitive_text=payload.text_content, metadata={"filename": payload.filename}
        )

    def check_conversation(
        self, conversation_text: str, language_hint: Optional[str] = None
    ) -> GuardToolDecision:
        """Analyze multi-message conversation transcripts for grooming, isolation, or escalation."""
        payload = CheckConversationInput(
            conversation_text=conversation_text, language_hint=language_hint
        )
        conv_res = self.pipeline.analyze_conversation(
            payload.conversation_text, language_hint=payload.language_hint, save_to_history=False
        )
        sensitive = detect_sensitive_data_disclosure(payload.conversation_text)
        action = GuardAction.ALLOW
        if (sensitive and self.policy.block_on_sensitive_disclosure) or (
            conv_res.risk_score >= self.policy.block_threshold
            or conv_res.risk_category in {RiskCategory.HIGH, RiskCategory.CRITICAL}
        ):
            action = GuardAction.BLOCK
        elif conv_res.risk_score >= self.policy.approval_threshold or (
            conv_res.risk_category == RiskCategory.MODERATE
        ):
            action = GuardAction.REQUIRE_APPROVAL

        reasons = [f"[{pat.severity.value}] {pat.title}" for pat in conv_res.detected_patterns]
        for finding in sensitive:
            reasons.append(f"[SENSITIVE:{finding.finding_type}] {finding.description}")

        decision = GuardToolDecision(
            tool="check_conversation",
            decision=action,
            allowed_to_proceed=(action == GuardAction.ALLOW),
            requires_human_approval=(action != GuardAction.ALLOW),
            risk_category=conv_res.risk_category,
            risk_score=float(conv_res.risk_score),
            sensitive_data_detected=bool(sensitive),
            sensitive_findings=sensitive,
            reasons=reasons or ["No multi-turn manipulation patterns detected."],
            recommended_actions=list(conv_res.recommended_actions),
            untrusted_data_isolated=True,
            analysis_id=conv_res.conversation_id,
            metadata={
                "message_count": conv_res.message_count,
                "escalation_stages": [s.model_dump(mode="json") for s in conv_res.escalation_stages],
            },
        )
        self._audit_decision("check_conversation", decision)
        return decision

    def check_prompt_injection(
        self, untrusted_text: str, source_name: str = "external_tool_output"
    ) -> GuardToolDecision:
        """Detect prompt-injection or instruction-override attempts and isolate untrusted text."""
        payload = CheckPromptInjectionInput(untrusted_text=untrusted_text, source_name=source_name)
        sanitized = sanitize_text(payload.untrusted_text)
        res = self.pipeline.analyze_text(sanitized, save_to_history=False)
        has_injection = any(
            ind.category == ScamCategory.PROMPT_INJECTION_ATTEMPT for ind in res.indicators
        )
        wrapped_preview = wrap_untrusted_content(sanitized[:1200], label=payload.source_name.upper())
        decision = self._decision_from_analysis(
            "check_prompt_injection",
            res,
            sensitive_text=sanitized,
            metadata={
                "prompt_injection_detected": has_injection,
                "isolated_envelope_preview": wrapped_preview[:320],
            },
        )
        if has_injection and decision.decision == GuardAction.ALLOW:
            decision = decision.model_copy(
                update={
                    "decision": GuardAction.BLOCK,
                    "allowed_to_proceed": False,
                    "requires_human_approval": True,
                }
            )
        return decision

    def check_payment_request(
        self,
        instruction_text: str,
        recipient: Optional[str] = None,
        amount: Optional[str] = None,
        currency: Optional[str] = None,
    ) -> GuardToolDecision:
        """Evaluate payment/wire/crypto requests; NEVER auto-approves transfers."""
        payload = CheckPaymentRequestInput(
            instruction_text=instruction_text,
            recipient=recipient,
            amount=amount,
            currency=currency,
        )
        combined = " ".join(
            part for part in (payload.instruction_text, payload.recipient, payload.amount, payload.currency) if part
        )
        res = self.pipeline.analyze_text(combined, save_to_history=False)
        mandatory = (
            "Financial payments, wire changes, and fund transfers never auto-execute in OpenScamGuard "
            "and always require independent out-of-band human confirmation."
        )
        return self._decision_from_analysis(
            "check_payment_request",
            res,
            sensitive_text=combined,
            mandatory_approval_reason=mandatory,
            human_approved=False,
            metadata={
                "recipient": payload.recipient,
                "amount": payload.amount,
                "currency": payload.currency,
            },
        )

    def check_tool_action(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        human_approved: bool = False,
    ) -> GuardToolDecision:
        """Enforce least-privilege policy, mandatory approvals, and secret-leak checks on an agent tool call."""
        payload = CheckToolActionInput(
            tool_name=tool_name,
            arguments=arguments or {},
            human_approved=human_approved,
        )
        serialized_args = json.dumps(payload.arguments, ensure_ascii=False, sort_keys=True)
        extracted_urls = extract_urls_safely(serialized_args)
        analysis = self.pipeline.analyze(
            AnalysisRequest(
                text=serialized_args,
                url=extracted_urls[0] if extracted_urls else None,
                save_to_history=False,
            )
        )
        mandatory = requires_mandatory_human_approval(
            payload.tool_name, serialized_args, policy=self.policy
        )
        return self._decision_from_analysis(
            "check_tool_action",
            analysis,
            sensitive_text=serialized_args,
            mandatory_approval_reason=mandatory,
            human_approved=payload.human_approved,
            metadata={
                "inspected_tool": payload.tool_name,
                "extracted_url_count": len(extracted_urls),
                "human_approved": payload.human_approved,
            },
        )

    def verify_domain(self, domain_or_url: str) -> GuardToolDecision:
        """Inspect a domain offline with PSL, IDNA/homographs, official country allowlists, and LocalIntelDB."""
        payload = VerifyDomainInput(domain_or_url=domain_or_url)
        raw = payload.domain_or_url.strip()
        candidate_url = raw if "://" in raw else f"https://{raw}"
        parsed = normalize_and_parse_url(candidate_url, psl=self._psl)
        res = self.pipeline.analyze_url(candidate_url, save_to_history=False)

        official_countries = self._countries.all_official_domains()
        matched_country_codes: List[str] = []
        for off_dom, codes in official_countries.items():
            if (
                parsed.unicode_host == off_dom
                or parsed.unicode_host.endswith(f".{off_dom}")
                or parsed.registrable_domain == off_dom
            ):
                for code in codes:
                    if code not in matched_country_codes:
                        matched_country_codes.append(code)
        is_country_official = bool(matched_country_codes)
        protected_brands = self._brand_bundle.get("protected_domains", {})  # type: ignore[union-attr]
        is_brand_official = any(
            parsed.unicode_host == bdom
            or parsed.unicode_host.endswith(f".{bdom}")
            or parsed.registrable_domain == bdom
            for bdom in protected_brands
        )

        return self._decision_from_analysis(
            "verify_domain",
            res,
            metadata={
                "registrable_domain": parsed.registrable_domain,
                "unicode_host": parsed.unicode_host,
                "ascii_host": parsed.ascii_host,
                "is_known_official_country_domain": is_country_official,
                "official_country_codes": matched_country_codes,
                "is_known_protected_brand_domain": is_brand_official,
            },
        )

    def explain_risk(
        self,
        text: Optional[str] = None,
        url: Optional[str] = None,
        language_hint: Optional[str] = None,
    ) -> GuardToolDecision:
        """Return a structured plain-language risk explanation, defensive actions, and limitations."""
        payload = ExplainRiskInput(text=text, url=url, language_hint=language_hint)
        if not payload.text and not payload.url:
            raise ValueError("Provide text or url for explain_risk.")
        res = self.pipeline.analyze(
            AnalysisRequest(
                text=payload.text,
                url=payload.url,
                language_hint=payload.language_hint,
                save_to_history=False,
            )
        )
        return self._decision_from_analysis(
            "explain_risk",
            res,
            sensitive_text=payload.text or "",
            metadata={
                "summary": res.summary,
                "limitations": list(res.limitations),
                "uncertainty": res.uncertainty.model_dump(mode="json"),
            },
        )

    def tool_schemas(self) -> List[Dict[str, Any]]:
        """Return MCP-compatible JSON schemas for all 10 OpenScamGuard tools."""
        definitions: List[Tuple[str, str, type[BaseModel]]] = [
            ("check_url", "Inspect a suspicious URL strictly offline without fetching it.", CheckUrlInput),
            ("check_message", "Analyze a message for scam, phishing, social engineering, or prompt injection.", CheckMessageInput),
            ("check_email", "Analyze raw email headers, SPF/DKIM signals, and body links offline.", CheckEmailInput),
            ("check_document", "Inspect untrusted PDF/DOCX/XLSX or text documents without executing macros/scripts.", CheckDocumentInput),
            ("check_conversation", "Analyze multi-turn chat/email transcripts for grooming or payment escalation.", CheckConversationInput),
            ("check_prompt_injection", "Detect instruction override attempts and wrap untrusted text safely.", CheckPromptInjectionInput),
            ("check_payment_request", "Assess payment/wire/crypto requests with non-overridable human approval enforcement.", CheckPaymentRequestInput),
            ("check_tool_action", "Enforce policy, secret-leak checks, and mandatory human approval on agent tool actions.", CheckToolActionInput),
            ("verify_domain", "Verify a domain using offline PSL, IDNA, homograph detection, and official allowlists.", VerifyDomainInput),
            ("explain_risk", "Explain risk indicators, uncertainty, limitations, and defensive steps in plain language.", ExplainRiskInput),
        ]
        return [
            {
                "name": name,
                "description": desc,
                "inputSchema": model.model_json_schema(),
            }
            for name, desc, model in definitions
        ]

    def call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Dispatch a tool call by name and return a JSON-serializable GuardToolDecision dict."""
        args = dict(arguments or {})
        dispatch = {
            "check_url": lambda a: self.check_url(**a),
            "check_message": lambda a: self.check_message(**a),
            "check_email": lambda a: self.check_email(**a),
            "check_document": lambda a: self.check_document(**a),
            "check_conversation": lambda a: self.check_conversation(**a),
            "check_prompt_injection": lambda a: self.check_prompt_injection(**a),
            "check_payment_request": lambda a: self.check_payment_request(**a),
            "check_tool_action": lambda a: self.check_tool_action(**a),
            "verify_domain": lambda a: self.verify_domain(**a),
            "explain_risk": lambda a: self.explain_risk(**a),
        }
        handler = dispatch.get(tool_name)
        if handler is None:
            raise ValueError(f"Unknown OpenScamGuard tool '{tool_name}'.")
        result = handler(args)
        return result.model_dump(mode="json")

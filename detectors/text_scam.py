"""Deterministic, explainable text and social-engineering scam detector backed by canonical rules."""

from __future__ import annotations

import re
import unicodedata
from typing import List, Optional, Sequence, Set, Tuple

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.core.rule_engine import CanonicalRule, load_canonical_text_rules
from openscamdefense.detectors.base import AnalysisContext, BaseDetector
from openscamdefense.detectors.specialized import analyze_public_crypto_payload

_ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"}

# Loaded once from canonical rules/ JSON bundles so Python, JS, and tests share one source of truth.
_DEFAULT_RULES: Tuple[CanonicalRule, ...] = load_canonical_text_rules()


def _find_zero_width_obfuscation(text: str) -> int:
    return sum(1 for ch in text if ch in _ZERO_WIDTH_CHARS)


def _find_mixed_script_tokens(text: str) -> List[str]:
    """Detect individual words mixing Latin and Cyrillic/Greek homoglyph letters."""
    suspicious: List[str] = []
    for token in re.findall(r"[A-Za-z\u0370-\u03ff\u0400-\u04ff]{3,}", text):
        scripts: Set[str] = set()
        for ch in token:
            name = unicodedata.name(ch, "")
            if "LATIN" in name:
                scripts.add("LATIN")
            elif "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
        if "LATIN" in scripts and len(scripts) > 1:
            suspicious.append(token)
    return suspicious[:5]


class TextScamDetector(BaseDetector):
    """Rule-driven and lexical-obfuscation detector for text messages and emails."""

    name = "text_scam_detector"
    version = "2.0.0"
    supported_inputs = {
        InputType.TEXT,
        InputType.COMBINED,
        InputType.EMAIL,
        InputType.IMAGE,
        InputType.QR,
        InputType.AUDIO,
    }

    def __init__(self, rules: Optional[Sequence[CanonicalRule]] = None) -> None:
        self.rules: Tuple[CanonicalRule, ...] = tuple(rules) if rules is not None else _DEFAULT_RULES

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        raw_text = context.raw_text or ""
        text = context.normalized_text or raw_text
        if not text.strip():
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        # Strip zero-width characters into a clean copy for rule matching while also
        # scoring zero-width obfuscation separately.
        zw_count = _find_zero_width_obfuscation(raw_text)
        deobfuscated = "".join(ch for ch in text if ch not in _ZERO_WIDTH_CHARS)

        for rule in self.rules:
            if rule.negative_patterns and any(neg.search(deobfuscated) for neg in rule.negative_patterns):
                continue

            matched_snippet: str | None = None
            for pattern in rule.patterns:
                m = pattern.search(deobfuscated)
                if m:
                    matched_snippet = m.group(0).strip()
                    break

            if matched_snippet:
                indicators.append(
                    Indicator(
                        id=rule.rule_id,
                        detector=self.name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        title=rule.title,
                        explanation=rule.explanation,
                        recommended_action=rule.recommended_action,
                        correlation_group=rule.correlation_group,
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id=rule.rule_id,
                        snippet=matched_snippet[:240],
                        description=f"Matched pattern for '{rule.title}'.",
                    )
                )

        if zw_count >= 2:
            indicators.append(
                Indicator(
                    id="zero_width_obfuscation",
                    detector=self.name,
                    category=ScamCategory.SOCIAL_ENGINEERING,
                    severity=Severity.MEDIUM,
                    weight=0.45,
                    title="Hidden zero-width characters detected",
                    explanation=(
                        f"The text contains {zw_count} invisible zero-width characters, a technique "
                        "often used to evade keyword filters."
                    ),
                    recommended_action="Be suspicious of messages using invisible formatting tricks.",
                    correlation_group="obfuscation",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="zero_width_obfuscation",
                    snippet=f"{zw_count} invisible zero-width character(s)",
                    description="Invisible Unicode zero-width characters found inside message text.",
                )
            )

        mixed_tokens = _find_mixed_script_tokens(raw_text)
        if mixed_tokens:
            indicators.append(
                Indicator(
                    id="mixed_script_text_homoglyphs",
                    detector=self.name,
                    category=ScamCategory.HOMOGRAPH_IMPERSONATION,
                    severity=Severity.HIGH,
                    weight=0.58,
                    title="Mixed-script lookalike characters inside words",
                    explanation=(
                        "Words combine Latin letters with Cyrillic or Greek characters that look identical "
                        "to disguise keywords or brand names."
                    ),
                    recommended_action="Do not trust messages that disguise words with lookalike foreign characters.",
                    correlation_group="homograph",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="mixed_script_text_homoglyphs",
                    snippet=", ".join(mixed_tokens),
                    description="Tokens mixing Latin and Cyrillic/Greek scripts.",
                )
            )

        crypto_inds, crypto_evs = analyze_public_crypto_payload(deobfuscated, detector_name=self.name)
        indicators.extend(crypto_inds)
        evidence.extend(crypto_evs)

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )

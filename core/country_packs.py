"""Global country and language pack loader, registry, and detector."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Sequence, Set, Tuple

from openscamdefense.core.models import DetectorResult, EvidenceItem, Indicator, InputType, ScamCategory, Severity
from openscamdefense.core.rule_engine import _default_rules_root
from openscamdefense.core.security import redact_sensitive_text, validate_regex_safety
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

_REQUIRED_PACK_FIELDS = (
    "country_code",
    "country_name",
    "languages",
    "official_domains",
    "payment_systems",
    "local_brands",
    "reporting_resources",
    "localized_warnings",
    "scam_rules",
    "benign_test_cases",
)


@dataclass(frozen=True)
class CountryPackRule:
    """Validated country-specific fraud detection rule."""

    rule_id: str
    country_code: str
    category: ScamCategory
    severity: Severity
    weight: float
    title: str
    explanation: str
    recommended_action: str
    patterns: Tuple[Pattern[str], ...]
    raw_patterns: Tuple[str, ...]


@dataclass(frozen=True)
class CountryPack:
    """Localized country fraud context, official domain allowlist, and detection rules."""

    country_code: str
    country_name: str
    languages: Tuple[str, ...]
    official_domains: Tuple[str, ...]
    payment_systems: Tuple[str, ...]
    local_brands: Tuple[str, ...]
    reporting_resources: Tuple[Dict[str, str], ...]
    localized_warnings: Dict[str, str]
    scam_rules: Tuple[CountryPackRule, ...]
    benign_test_cases: Tuple[str, ...]


def _parse_country_pack_file(path: Path) -> CountryPack:
    """Parse and validate a single country pack JSON definition."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    for req in _REQUIRED_PACK_FIELDS:
        if req not in raw:
            raise ValueError(f"Country pack {path.name} missing required field '{req}'.")

    code = str(raw["country_code"]).upper()
    rules: List[CountryPackRule] = []
    for item in raw.get("scam_rules", []):
        compiled_patterns: List[Pattern[str]] = []
        raw_patterns: List[str] = []
        for pat in item.get("patterns", []):
            validate_regex_safety(pat)
            compiled_patterns.append(re.compile(pat, re.IGNORECASE | re.UNICODE))
            raw_patterns.append(pat)
        rules.append(
            CountryPackRule(
                rule_id=str(item["id"]),
                country_code=code,
                category=ScamCategory(str(item["category"])),
                severity=Severity(str(item["severity"])),
                weight=float(item["weight"]),
                title=str(item["title"]),
                explanation=str(item["explanation"]),
                recommended_action=str(item["recommended_action"]),
                patterns=tuple(compiled_patterns),
                raw_patterns=tuple(raw_patterns),
            )
        )

    resources = tuple(
        {
            "name": str(res.get("name", "")),
            "contact": str(res.get("contact", "")),
            "url": str(res.get("url", "")),
        }
        for res in raw.get("reporting_resources", [])
        if isinstance(res, dict)
    )

    return CountryPack(
        country_code=code,
        country_name=str(raw["country_name"]),
        languages=tuple(str(lang) for lang in raw.get("languages", [])),
        official_domains=tuple(str(dom).lower() for dom in raw.get("official_domains", [])),
        payment_systems=tuple(str(pay) for pay in raw.get("payment_systems", [])),
        local_brands=tuple(str(brand) for brand in raw.get("local_brands", [])),
        reporting_resources=resources,
        localized_warnings={str(k): str(v) for k, v in raw.get("localized_warnings", {}).items()},
        scam_rules=tuple(rules),
        benign_test_cases=tuple(str(case) for case in raw.get("benign_test_cases", [])),
    )


class CountryPackRegistry:
    """In-memory registry of verified regional country packs."""

    def __init__(self, packs: Sequence[CountryPack]) -> None:
        self._packs: Dict[str, CountryPack] = {pack.country_code: pack for pack in packs}

    @classmethod
    def load(cls, countries_dir: Optional[Path] = None) -> "CountryPackRegistry":
        """Load and validate all country packs under rules/countries/."""
        target_dir = countries_dir or (_default_rules_root() / "countries")
        packs: List[CountryPack] = []
        if target_dir.exists():
            for path in sorted(target_dir.glob("*.json")):
                if path.name == "schema.json":
                    continue
                packs.append(_parse_country_pack_file(path))
        return cls(packs)

    def list_packs(self) -> List[CountryPack]:
        """Return all registered country packs sorted by ISO country code."""
        return [self._packs[k] for k in sorted(self._packs.keys())]

    def get_pack(self, country_code: str) -> Optional[CountryPack]:
        """Return the country pack for country_code, or None if unavailable."""
        return self._packs.get((country_code or "").strip().upper())

    def all_official_domains(self) -> Dict[str, List[str]]:
        """Map normalized official domains across packs to their country codes."""
        mapping: Dict[str, List[str]] = {}
        for pack in self.list_packs():
            for domain in pack.official_domains:
                mapping.setdefault(domain, []).append(pack.country_code)
        return mapping

    def reporting_resources_for(self, country_code: str) -> List[Dict[str, str]]:
        """Return verified reporting channels configured for a country pack."""
        pack = self.get_pack(country_code)
        if pack is None:
            return []
        return [dict(item) for item in pack.reporting_resources]

    def to_summary_list(self) -> List[Dict[str, Any]]:
        """Serialize compact pack summaries for REST API and CLI listings."""
        return [
            {
                "country_code": pack.country_code,
                "country_name": pack.country_name,
                "languages": list(pack.languages),
                "rule_count": len(pack.scam_rules),
                "official_domain_count": len(pack.official_domains),
                "payment_systems": list(pack.payment_systems),
            }
            for pack in self.list_packs()
        ]

    def to_detail_dict(self, country_code: str) -> Optional[Dict[str, Any]]:
        """Serialize complete non-sensitive metadata for a country pack."""
        pack = self.get_pack(country_code)
        if pack is None:
            return None
        return {
            "country_code": pack.country_code,
            "country_name": pack.country_name,
            "languages": list(pack.languages),
            "official_domains": list(pack.official_domains),
            "payment_systems": list(pack.payment_systems),
            "local_brands": list(pack.local_brands),
            "reporting_resources": [dict(res) for res in pack.reporting_resources],
            "localized_warnings": dict(pack.localized_warnings),
            "rule_ids": [rule.rule_id for rule in pack.scam_rules],
            "benign_test_cases_count": len(pack.benign_test_cases),
        }


class CountryPackDetector(BaseDetector):
    """Apply localized fraud rules and verified regional reporting guidance."""

    name = "country_pack_detector"
    version = "0.8.0"
    supported_inputs: Set[InputType] = {
        InputType.TEXT,
        InputType.URL,
        InputType.COMBINED,
        InputType.EMAIL,
        InputType.IMAGE,
        InputType.QR,
        InputType.CONVERSATION,
        InputType.DOCUMENT,
    }

    def __init__(
        self,
        registry: Optional[CountryPackRegistry] = None,
        country_codes: Optional[Sequence[str]] = None,
    ) -> None:
        self._registry = registry or CountryPackRegistry.load()
        self._country_codes: Optional[Tuple[str, ...]] = (
            tuple(code.strip().upper() for code in country_codes if code and code.strip())
            if country_codes
            else None
        )

    def _active_packs(self) -> List[CountryPack]:
        if not self._country_codes:
            return self._registry.list_packs()
        selected: List[CountryPack] = []
        for code in self._country_codes:
            pack = self._registry.get_pack(code)
            if pack is not None:
                selected.append(pack)
        return selected

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        """Scan untrusted text against active country-pack scam rules."""
        text = context.normalized_text or context.raw_text or ""
        if not text.strip():
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []
        warnings: List[str] = []

        for pack in self._active_packs():
            matched_pack_rule = False
            for rule in pack.scam_rules:
                for pat in rule.patterns:
                    match = pat.search(text)
                    if not match:
                        continue
                    matched_pack_rule = True
                    action = rule.recommended_action
                    if pack.reporting_resources:
                        first_res = pack.reporting_resources[0]
                        action = (
                            f"{action} Regional report channel ({pack.country_name}): "
                            f"{first_res.get('name', '')} {first_res.get('contact', '')}."
                        ).strip()
                    indicators.append(
                        Indicator(
                            id=rule.rule_id,
                            detector=self.name,
                            category=rule.category,
                            severity=rule.severity,
                            weight=rule.weight,
                            title=rule.title,
                            explanation=rule.explanation,
                            recommended_action=action,
                            correlation_group=f"country_{pack.country_code.lower()}_{rule.category.value}",
                        )
                    )
                    evidence.append(
                        EvidenceItem(
                            detector=self.name,
                            indicator_id=rule.rule_id,
                            snippet=redact_sensitive_text(match.group(0), max_length=160),
                            description=f"Matched {pack.country_name} ({pack.country_code}) fraud pattern '{rule.rule_id}'.",
                        )
                    )
                    break
            if matched_pack_rule and context.language_hint in pack.localized_warnings:
                warnings.append(
                    f"[{pack.country_code}] {pack.localized_warnings[context.language_hint]}"
                )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
            warnings=warnings,
        )

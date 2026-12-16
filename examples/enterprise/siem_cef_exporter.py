"""Enterprise SIEM CEF & structured JSON alert exporter with PII redaction."""

from __future__ import annotations

import json
from typing import Any, Dict

from openscamdefense import __version__
from openscamdefense.core.models import AnalysisResult, RiskCategory
from openscamdefense.core.security import redact_sensitive_text

_RISK_TO_CEF_SEVERITY = {
    RiskCategory.LOW: 2,
    RiskCategory.MODERATE: 5,
    RiskCategory.HIGH: 8,
    RiskCategory.CRITICAL: 10,
}


def _escape_cef(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


def to_cef_event(result: AnalysisResult) -> str:
    """Format an AnalysisResult as an ArcSight Common Event Format (CEF) syslog string."""
    sev = _RISK_TO_CEF_SEVERITY[result.risk_category]
    cats = ",".join(c.value for c in result.scam_categories) or "none"
    summary_safe = redact_sensitive_text(result.summary, max_length=200)
    ext = (
        f"externalId={result.analysis_id} "
        f"cs1Label=RiskCategory cs1={result.risk_category.value} "
        f"cfp1Label=HeuristicRiskScore cfp1={result.risk_score} "
        f"cs2Label=ScamCategories cs2={_escape_cef(cats)} "
        f"msg={_escape_cef(summary_safe)}"
    )
    return (
        f"CEF:0|OpenScamDefense|CoreEngine|{__version__}|"
        f"{result.input_type.value}|{ _escape_cef(result.risk_category.value.upper()) }|{sev}|{ext}"
    )


def to_siem_json(result: AnalysisResult) -> str:
    """Format an AnalysisResult into a compact, PII-redacted SIEM JSON event."""
    payload: Dict[str, Any] = {
        "vendor": "OpenScamDefense",
        "version": __version__,
        "analysis_id": result.analysis_id,
        "timestamp": result.analyzed_at.isoformat(),
        "input_type": result.input_type.value,
        "risk_category": result.risk_category.value,
        "risk_score": result.risk_score,
        "uncertainty": result.uncertainty.level.value,
        "scam_categories": [c.value for c in result.scam_categories],
        "indicator_ids": [i.id for i in result.indicators],
        "summary": redact_sensitive_text(result.summary, max_length=240),
    }
    return json.dumps(payload)

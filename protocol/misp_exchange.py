"""Bidirectional MISP Event JSON export and anti-PII-validated import."""

from __future__ import annotations

from typing import Any, Dict, List, Sequence
from uuid import uuid4

from openscamdefense.core.models import ScamCategory
from openscamdefense.protocol.schema import (
    IndicatorType,
    ProvenanceMetadata,
    ThreatIndicatorRecord,
    VerificationStatus,
)

_TYPE_TO_MISP = {
    IndicatorType.DOMAIN: "domain",
    IndicatorType.URL: "url",
    IndicatorType.REGEX_PATTERN: "pattern-in-file",
    IndicatorType.CRYPTO_WALLET: "btc",
}

_MISP_TO_TYPE = {
    "domain": IndicatorType.DOMAIN,
    "hostname": IndicatorType.DOMAIN,
    "url": IndicatorType.URL,
    "uri": IndicatorType.URL,
    "pattern-in-file": IndicatorType.REGEX_PATTERN,
    "btc": IndicatorType.CRYPTO_WALLET,
}


def export_misp_event(
    records: Sequence[ThreatIndicatorRecord],
    info: str = "OpenScamDefense Verified Scam Indicators",
) -> Dict[str, Any]:
    """Export validated ThreatIndicatorRecords to MISP Event JSON."""
    attributes: List[Dict[str, Any]] = []
    for rec in records:
        if rec.verification_status == VerificationStatus.REVOKED:
            continue
        attributes.append(
            {
                "uuid": rec.indicator_id.replace("indicator--", ""),
                "type": _TYPE_TO_MISP.get(rec.indicator_type, "other"),
                "category": "Social engineering",
                "value": rec.pattern_value,
                "comment": rec.description,
                "to_ids": rec.verification_status == VerificationStatus.VERIFIED,
                "Tag": [
                    {"name": f"osd:category={rec.scam_category.value}"},
                    {"name": f"osd:status={rec.verification_status.value}"},
                ],
            }
        )

    return {
        "Event": {
            "uuid": str(uuid4()),
            "info": info,
            "distribution": "3",
            "threat_level_id": "2",
            "analysis": "2",
            "Attribute": attributes,
        }
    }


def import_misp_event(
    event_payload: Dict[str, Any],
    source_id: str = "misp-import",
) -> List[ThreatIndicatorRecord]:
    """Import MISP Event JSON into ThreatIndicatorRecords with strict anti-PII checks."""
    event = event_payload.get("Event", event_payload)
    attributes = event.get("Attribute", [])
    records: List[ThreatIndicatorRecord] = []

    for attr in attributes:
        misp_type = str(attr.get("type", "")).lower()
        ind_type = _MISP_TO_TYPE.get(misp_type)
        if ind_type is None:
            continue

        scam_cat = ScamCategory.PHISHING
        for tag in attr.get("Tag", []):
            name = str(tag.get("name", ""))
            if name.startswith("osd:category="):
                raw_cat = name.split("=", 1)[-1]
                try:
                    scam_cat = ScamCategory(raw_cat)
                except ValueError:
                    pass

        rec = ThreatIndicatorRecord(
            indicator_type=ind_type,
            pattern_value=str(attr.get("value", "")).strip(),
            scam_category=scam_cat,
            description=str(attr.get("comment") or "Imported MISP defensive indicator")[:490],
            verification_status=(
                VerificationStatus.VERIFIED
                if attr.get("to_ids")
                else VerificationStatus.PROVISIONAL
            ),
            provenance=ProvenanceMetadata(source_id=source_id, source_type="misp_exchange"),
        )
        records.append(rec)

    return records

"""Export OpenScamDefense ThreatIndicatorRecords to standard STIX 2.1 bundles."""

from __future__ import annotations

from typing import Any, Dict, Sequence
from uuid import uuid4

from openscamdefense.protocol.schema import (
    IndicatorType,
    ThreatIndicatorRecord,
    VerificationStatus,
)


def _to_stix_pattern(record: ThreatIndicatorRecord) -> str:
    escaped = record.pattern_value.replace("'", "\\'")
    if record.indicator_type == IndicatorType.DOMAIN:
        return f"[domain-name:value = '{escaped}']"
    if record.indicator_type == IndicatorType.URL:
        return f"[url:value = '{escaped}']"
    if record.indicator_type == IndicatorType.CRYPTO_WALLET:
        return f"[x-osd-crypto-wallet:address = '{escaped}']"
    return f"[x-osd-text:pattern = '{escaped}']"


def to_stix_indicator(record: ThreatIndicatorRecord) -> Dict[str, Any]:
    """Convert a ThreatIndicatorRecord into a STIX 2.1 Indicator object."""
    stix_id = (
        record.indicator_id
        if record.indicator_id.startswith("indicator--")
        else f"indicator--{uuid4()}"
    )
    obj: Dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id,
        "created": record.created_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "modified": record.created_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "name": f"{record.scam_category.value}: {record.indicator_type.value}",
        "description": record.description,
        "indicator_types": ["malicious-activity"],
        "pattern": _to_stix_pattern(record),
        "pattern_type": "stix",
        "valid_from": record.valid_from.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "valid_until": record.valid_until.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "labels": [record.scam_category.value, record.verification_status.value, *record.tags],
        "revoked": record.verification_status == VerificationStatus.REVOKED,
        "x_osd_schema_version": record.schema_version,
        "x_osd_provenance": record.provenance.model_dump(),
    }
    if record.supersedes_id:
        obj["x_osd_supersedes"] = record.supersedes_id
    if record.revocation_reason:
        obj["x_osd_revocation_reason"] = record.revocation_reason
    return obj


def export_stix_bundle(records: Sequence[ThreatIndicatorRecord]) -> Dict[str, Any]:
    """Serialize validated ThreatIndicatorRecords into a STIX 2.1 bundle."""
    return {
        "type": "bundle",
        "id": f"bundle--{uuid4()}",
        "objects": [to_stix_indicator(r) for r in records],
    }

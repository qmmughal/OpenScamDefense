"""Detached cryptographic HMAC-SHA256 signing and verification for threat indicators."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Dict

from openscamdefense.protocol.schema import ThreatIndicatorRecord


def _canonical_payload(record: ThreatIndicatorRecord) -> bytes:
    """Produce a deterministic canonical byte representation excluding signature fields."""
    payload: Dict[str, object] = {
        "schema_version": record.schema_version,
        "indicator_id": record.indicator_id,
        "indicator_type": record.indicator_type.value,
        "pattern_value": record.pattern_value,
        "scam_category": record.scam_category.value,
        "verification_status": record.verification_status.value,
        "source_id": record.provenance.source_id,
        "valid_from": record.valid_from.isoformat(),
        "valid_until": record.valid_until.isoformat(),
        "supersedes_id": record.supersedes_id,
        "revocation_reason": record.revocation_reason,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_indicator(
    record: ThreatIndicatorRecord,
    secret_key: bytes,
    key_id: str = "osd-hmac-v1",
) -> ThreatIndicatorRecord:
    """Attach an HMAC-SHA256 signature to a ThreatIndicatorRecord."""
    if not secret_key:
        raise ValueError("secret_key must be non-empty.")
    mac = hmac.new(secret_key, _canonical_payload(record), hashlib.sha256).digest()
    sig_b64 = base64.b64encode(mac).decode("ascii")
    updated_prov = record.provenance.model_copy(
        update={
            "signature_algorithm": f"HMAC-SHA256:{key_id}",
            "signature_b64": sig_b64,
        }
    )
    return record.model_copy(update={"provenance": updated_prov})


def verify_indicator_signature(record: ThreatIndicatorRecord, secret_key: bytes) -> bool:
    """Verify detached HMAC-SHA256 signature in constant time."""
    if not secret_key or not record.provenance.signature_b64:
        return False
    expected = hmac.new(secret_key, _canonical_payload(record), hashlib.sha256).digest()
    try:
        actual = base64.b64decode(record.provenance.signature_b64.encode("ascii"), validate=True)
    except Exception:
        return False
    return hmac.compare_digest(expected, actual)

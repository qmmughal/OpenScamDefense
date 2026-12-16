"""Detached cryptographic HMAC-SHA256 and Ed25519 signing for threat indicators."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Dict, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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


def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    """Generate a raw 32-byte Ed25519 (private_key_bytes, public_key_bytes) keypair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def sign_indicator_ed25519(
    record: ThreatIndicatorRecord,
    private_key_bytes: bytes,
    key_id: str = "osd-ed25519-v1",
) -> ThreatIndicatorRecord:
    """Attach an asymmetric Ed25519 detached signature to a ThreatIndicatorRecord."""
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    sig = priv.sign(_canonical_payload(record))
    sig_b64 = base64.b64encode(sig).decode("ascii")
    updated_prov = record.provenance.model_copy(
        update={
            "signature_algorithm": f"Ed25519:{key_id}",
            "signature_b64": sig_b64,
        }
    )
    return record.model_copy(update={"provenance": updated_prov})


def verify_indicator_ed25519(
    record: ThreatIndicatorRecord,
    public_key_bytes: bytes,
) -> bool:
    """Verify an asymmetric Ed25519 signature using only the public key."""
    if not record.provenance.signature_b64:
        return False
    if not (record.provenance.signature_algorithm or "").startswith("Ed25519"):
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        sig = base64.b64decode(record.provenance.signature_b64.encode("ascii"), validate=True)
        pub.verify(sig, _canonical_payload(record))
        return True
    except Exception:
        return False

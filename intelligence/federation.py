"""OpenScamIntel signed bundle exchange, Ed25519 key rotation, rollback protection, and campaign clustering."""

from __future__ import annotations

import base64
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, Field

from openscamdefense.core.domain_parser import normalize_and_parse_url
from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    Severity,
)
from openscamdefense.detectors.base import AnalysisContext, BaseDetector
from openscamdefense.intelligence.store import IntelIndicator, IntelIndicatorType, LocalIntelDB


class BundleVerificationError(ValueError):
    """Raised when a signed OpenScamIntel bundle fails Ed25519 verification or key checks."""


class RollbackProtectionError(ValueError):
    """Raised when a peer bundle attempts replay or rollback to an older sequence number."""


class KeyEntry(BaseModel):
    key_id: str
    public_key_b64: str
    status: str = "active"  # active, retired (verify historical only), revoked (rejected)


class TrustedKeyring:
    """Manages Ed25519 trusted peer public keys with key rotation and revocation."""

    def __init__(self) -> None:
        self._keys: Dict[str, KeyEntry] = {}

    def add_key(self, key_id: str, public_key_bytes: bytes, status: str = "active") -> None:
        self._keys[key_id] = KeyEntry(
            key_id=key_id,
            public_key_b64=base64.b64encode(public_key_bytes).decode("ascii"),
            status=status,
        )

    def retire_key(self, key_id: str) -> None:
        if key_id in self._keys:
            self._keys[key_id].status = "retired"

    def revoke_key(self, key_id: str) -> None:
        if key_id in self._keys:
            self._keys[key_id].status = "revoked"

    def get_verification_key(self, key_id: str) -> Ed25519PublicKey:
        entry = self._keys.get(key_id)
        if not entry:
            raise BundleVerificationError(f"Unknown signing key '{key_id}'.")
        if entry.status == "revoked":
            raise BundleVerificationError(f"Signing key '{key_id}' has been revoked.")
        raw = base64.b64decode(entry.public_key_b64.encode("ascii"))
        return Ed25519PublicKey.from_public_bytes(raw)


class SignedIntelBundle(BaseModel):
    """Signed incremental OpenScamIntel delta bundle."""

    schema_version: str = "osd-intel-bundle/1.0"
    node_id: str
    bundle_sequence: int = Field(..., ge=1)
    key_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    indicators: List[IntelIndicator] = Field(default_factory=list)
    signature_b64: str = ""


def _bundle_canonical_bytes(bundle: SignedIntelBundle) -> bytes:
    payload = {
        "schema_version": bundle.schema_version,
        "node_id": bundle.node_id,
        "bundle_sequence": bundle.bundle_sequence,
        "key_id": bundle.key_id,
        "created_at": bundle.created_at.isoformat(),
        "indicators": [json.loads(ind.model_dump_json()) for ind in bundle.indicators],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def export_signed_bundle(
    db: LocalIntelDB,
    node_id: str,
    bundle_sequence: int,
    private_key_bytes: bytes,
    key_id: str,
    since_seq: int = 0,
) -> SignedIntelBundle:
    """Export active + revoked delta indicators since `since_seq` into an Ed25519-signed bundle."""
    records = db.list_indicators(include_revoked=True, include_expired=False, since_seq=since_seq)
    unsigned = SignedIntelBundle(
        node_id=node_id,
        bundle_sequence=bundle_sequence,
        key_id=key_id,
        indicators=records,
    )
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    sig = priv.sign(_bundle_canonical_bytes(unsigned))
    return unsigned.model_copy(update={"signature_b64": base64.b64encode(sig).decode("ascii")})


def import_signed_bundle(
    db: LocalIntelDB,
    bundle: SignedIntelBundle,
    keyring: TrustedKeyring,
) -> int:
    """Verify Ed25519 signature, check key rotation/revocation & rollback protection, and ingest atomically."""
    if not bundle.signature_b64:
        raise BundleVerificationError("SignedIntelBundle is missing signature_b64.")
    pub = keyring.get_verification_key(bundle.key_id)
    try:
        sig = base64.b64decode(bundle.signature_b64.encode("ascii"), validate=True)
        pub.verify(sig, _bundle_canonical_bytes(bundle))
    except (InvalidSignature, ValueError) as exc:
        raise BundleVerificationError("Bundle signature verification failed.") from exc

    # Rollback protection check
    last_seq = db.get_node_sequence(bundle.node_id)
    if bundle.bundle_sequence <= last_seq:
        raise RollbackProtectionError(
            f"Rollback/replay rejected for node '{bundle.node_id}': incoming seq {bundle.bundle_sequence} <= last seen {last_seq}."
        )

    ingested = 0
    with db._connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        for ind in bundle.indicators:
            clean = db._validate_indicator(ind)
            db._upsert_in_tx(conn, clean)
            ingested += 1
        conn.execute(
            """
            INSERT OR REPLACE INTO node_sync_state (node_id, last_sequence, updated_at)
            VALUES (?, ?, ?)
            """,
            (bundle.node_id, bundle.bundle_sequence, datetime.now(timezone.utc).isoformat()),
        )
    return ingested


class CampaignCluster(BaseModel):
    cluster_key: str
    scam_category: str
    brand_target: str
    indicator_count: int
    indicator_ids: List[str]


def cluster_campaigns(indicators: Sequence[IntelIndicator]) -> List[CampaignCluster]:
    """Group related active indicators by explicit campaign_id or brand + category."""
    groups: Dict[str, List[IntelIndicator]] = defaultdict(list)
    for ind in indicators:
        if ind.revoked:
            continue
        key = ind.campaign_id or f"{ind.brand_target or 'generic'}:{ind.scam_category.value}"
        groups[key].append(ind)

    clusters: List[CampaignCluster] = []
    for k, items in sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True):
        clusters.append(
            CampaignCluster(
                cluster_key=k,
                scam_category=items[0].scam_category.value,
                brand_target=items[0].brand_target or "unspecified",
                indicator_count=len(items),
                indicator_ids=[i.indicator_id for i in items],
            )
        )
    return clusters


class LocalIntelDetector(BaseDetector):
    """Matches URLs, domains, and scrubbed template fingerprints against LocalIntelDB strictly offline."""

    name = "openscamintel_local_detector"
    version = "1.0.0"
    supported_inputs = {
        InputType.TEXT,
        InputType.URL,
        InputType.COMBINED,
        InputType.EMAIL,
        InputType.IMAGE,
        InputType.QR,
        InputType.DOCUMENT,
    }

    def __init__(self, intel_db: LocalIntelDB) -> None:
        self.intel_db = intel_db

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        urls: List[str] = []
        if context.target_url:
            urls.append(context.target_url)
        urls.extend(context.extracted_urls)
        matches = self.intel_db.match_offline(text=context.raw_text or "", urls=urls)
        if not matches:
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []
        for match in matches:
            eff_score = match.source_reliability * match.confidence
            weight = round(max(0.45, min(0.88, eff_score)), 2)
            sev = Severity.CRITICAL if weight >= 0.78 else Severity.HIGH
            indicators.append(
                Indicator(
                    id=f"intel_{match.indicator_type.value}_match",
                    detector=self.name,
                    category=match.scam_category,
                    severity=sev,
                    weight=weight,
                    title=f"Verified local OpenScamIntel match ({match.indicator_type.value})",
                    explanation=(
                        f"Matched local threat-intelligence indicator '{match.indicator_id}' from '{match.source_id}' "
                        f"(confidence={match.confidence}, reliability={match.source_reliability})."
                    ),
                    recommended_action="Treat this domain or scam template as confirmed malicious threat intelligence and verify independently.",
                    correlation_group="threat_intelligence",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id=f"intel_{match.indicator_type.value}_match",
                    snippet=match.normalized_value[:200],
                    description=f"OpenScamIntel source={match.source_id}, campaign={match.campaign_id or 'none'}",
                )
            )
        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )

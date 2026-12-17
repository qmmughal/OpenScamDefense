"""OpenScamIntel: privacy-preserving, federated, offline-capable scam threat intelligence."""

from openscamdefense.intelligence.federation import (
    BundleVerificationError,
    CampaignCluster,
    LocalIntelDetector,
    RollbackProtectionError,
    SignedIntelBundle,
    TrustedKeyring,
    cluster_campaigns,
    export_signed_bundle,
    import_signed_bundle,
)
from openscamdefense.intelligence.feeds import (
    ingest_feed_records,
    parse_openphish_lines,
    parse_phishtank_json,
    parse_urlhaus_csv,
)
from openscamdefense.intelligence.store import (
    AppealRecord,
    IntelIndicator,
    IntelIndicatorType,
    IntelPolicyError,
    LocalIntelDB,
    compute_template_fingerprint,
)

__all__ = [
    "AppealRecord",
    "BundleVerificationError",
    "CampaignCluster",
    "IntelIndicator",
    "IntelIndicatorType",
    "IntelPolicyError",
    "LocalIntelDB",
    "LocalIntelDetector",
    "RollbackProtectionError",
    "SignedIntelBundle",
    "TrustedKeyring",
    "cluster_campaigns",
    "compute_template_fingerprint",
    "export_signed_bundle",
    "import_signed_bundle",
    "ingest_feed_records",
    "parse_openphish_lines",
    "parse_phishtank_json",
    "parse_urlhaus_csv",
]

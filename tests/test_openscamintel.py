"""Tests for OpenScamIntel federated threat intelligence, anti-poisoning, signing, and REST API."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.models import AnalysisRequest, RiskCategory, ScamCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.intelligence import (
    BundleVerificationError,
    IntelIndicator,
    IntelIndicatorType,
    IntelPolicyError,
    LocalIntelDB,
    RollbackProtectionError,
    TrustedKeyring,
    cluster_campaigns,
    compute_template_fingerprint,
    export_signed_bundle,
    ingest_feed_records,
    import_signed_bundle,
    parse_openphish_lines,
    parse_phishtank_json,
    parse_urlhaus_csv,
)


class OpenScamIntelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.db = LocalIntelDB(db_path=self.root / "intel.db")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_anti_pii_and_protected_domain_poisoning_rejected(self) -> None:
        with self.assertRaises(IntelPolicyError):
            self.db.upsert_indicator(
                IntelIndicator(
                    indicator_type=IntelIndicatorType.BRAND_IMPERSONATION,
                    pattern_value="victim.user@example.com contacted support",
                    scam_category=ScamCategory.IMPERSONATION,
                    source_id="test:unit",
                )
            )
        with self.assertRaises(IntelPolicyError):
            self.db.upsert_indicator(
                IntelIndicator(
                    indicator_type=IntelIndicatorType.DOMAIN,
                    pattern_value="google.com",
                    scam_category=ScamCategory.PHISHING,
                    source_id="test:unit",
                )
            )
        with self.assertRaises(IntelPolicyError):
            self.db.upsert_indicator(
                IntelIndicator(
                    indicator_type=IntelIndicatorType.DOMAIN,
                    pattern_value="portal.sbp.org.pk",
                    scam_category=ScamCategory.PHISHING,
                    source_id="test:unit",
                )
            )

    def test_atomic_upsert_revocation_wins_and_appeal_lifecycle(self) -> None:
        ind = self.db.upsert_indicator(
            IntelIndicator(
                indicator_id="ind_test_rev1",
                indicator_type=IntelIndicatorType.DOMAIN,
                pattern_value="scam-airdrop-claim.xyz",
                scam_category=ScamCategory.CRYPTO_FRAUD,
                campaign_id="camp_wallet_01",
                source_id="feed:community",
                confidence=0.72,
            )
        )
        self.assertEqual(len(self.db.match_offline(urls=["https://scam-airdrop-claim.xyz/connect"])), 1)

        appeal = self.db.submit_appeal(
            indicator_id=ind.indicator_id,
            appellant_id="reviewer_alice",
            reason="Verified false positive test domain.",
        )
        resolved = self.db.resolve_appeal(appeal_id=appeal.appeal_id, reviewer_id="mod_bob", uphold=True)
        self.assertEqual(resolved.status, "upheld_revoked")
        self.assertEqual(self.db.match_offline(urls=["https://scam-airdrop-claim.xyz/connect"]), [])

        # Revocation-wins rule: higher confidence upsert must not resurrect revoked indicator
        reup = self.db.upsert_indicator(
            IntelIndicator(
                indicator_id="ind_test_rev1",
                indicator_type=IntelIndicatorType.DOMAIN,
                pattern_value="scam-airdrop-claim.xyz",
                scam_category=ScamCategory.CRYPTO_FRAUD,
                source_id="feed:community",
                confidence=0.99,
            )
        )
        self.assertTrue(reup.revoked)
        self.assertEqual(self.db.match_offline(urls=["https://scam-airdrop-claim.xyz/connect"]), [])

    def test_signed_bundle_exchange_key_rotation_and_rollback_protection(self) -> None:
        priv1 = Ed25519PrivateKey.generate()
        pub1 = priv1.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        priv1_bytes = priv1.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

        priv2 = Ed25519PrivateKey.generate()
        pub2 = priv2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        priv2_bytes = priv2.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

        self.db.upsert_indicator(
            IntelIndicator(
                indicator_type=IntelIndicatorType.DOMAIN,
                pattern_value="bad-parcel-notice.top",
                scam_category=ScamCategory.PHISHING,
                campaign_id="camp_parcel",
                source_id="node:alpha",
            )
        )
        bundle1 = export_signed_bundle(
            db=self.db,
            node_id="node-alpha",
            bundle_sequence=1,
            private_key_bytes=priv1_bytes,
            key_id="k1",
        )

        peer_db = LocalIntelDB(db_path=self.root / "peer.db")
        keyring = TrustedKeyring()
        keyring.add_key("k1", pub1)
        keyring.add_key("k2", pub2)

        # Tampered bundle fails verification
        tampered = bundle1.model_copy(update={"bundle_sequence": 99})
        with self.assertRaises(BundleVerificationError):
            import_signed_bundle(peer_db, tampered, keyring)

        imported = import_signed_bundle(peer_db, bundle1, keyring)
        self.assertEqual(imported, 1)

        # Replay of sequence 1 triggers rollback protection
        with self.assertRaises(RollbackProtectionError):
            import_signed_bundle(peer_db, bundle1, keyring)

        # Rotate key: retire k1 (still verifies historical if needed), revoke k1 -> rejected
        keyring.revoke_key("k1")
        with self.assertRaises(BundleVerificationError):
            import_signed_bundle(peer_db, bundle1, keyring)

        # New bundle signed by k2 succeeds at seq 2
        bundle2 = export_signed_bundle(
            db=self.db,
            node_id="node-alpha",
            bundle_sequence=2,
            private_key_bytes=priv2_bytes,
            key_id="k2",
        )
        self.assertEqual(import_signed_bundle(peer_db, bundle2, keyring), 1)
        clusters = cluster_campaigns(peer_db.list_indicators())
        self.assertEqual(clusters[0].cluster_key, "camp_parcel")

    def test_offline_feed_parsers_and_pipeline_integration(self) -> None:
        op_items = parse_openphish_lines("https://fake-login-test.xyz/auth\nhttps://www.google.com/legal\n")
        uh_items = parse_urlhaus_csv(
            '# header\n123,"2026-01-01","http://malware-drop.top/bin.exe","online","trojan"\n'
        )
        pt_items = parse_phishtank_json(
            '[{"url": "https://verify-wallet-phish.cyou/login", "verified": "yes", "target": "CryptoWallet"}]'
        )
        accepted, rejected = ingest_feed_records(self.db, op_items + uh_items + pt_items)
        # google.com must be rejected by protected-domain guard
        self.assertEqual(accepted, 3)
        self.assertEqual(rejected, 1)

        # Pipeline with LocalIntelDB boosts match offline
        fp = compute_template_fingerprint("Your cloud storage invoice failed verify urgent https://x.example")
        self.db.upsert_indicator(
            IntelIndicator(
                indicator_type=IntelIndicatorType.TEMPLATE_FINGERPRINT,
                pattern_value=fp,
                scam_category=ScamCategory.PHISHING,
                source_id="feed:templates",
                confidence=0.90,
                source_reliability=0.90,
            )
        )
        pipeline = DetectionPipeline(intel_db=self.db)
        res = pipeline.analyze(AnalysisRequest(url="https://verify-wallet-phish.cyou/login"))
        self.assertIn(res.risk_category, {RiskCategory.MODERATE, RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertTrue(any(ind.detector == "openscamintel_local_detector" for ind in res.indicators))

    def test_fastapi_intel_routes(self) -> None:
        app = create_app(db_path=self.root / "history.db", intel_db_path=self.root / "api_intel.db")
        app.state.intel_db.upsert_indicator(
            IntelIndicator(
                indicator_id="ind_api_1",
                indicator_type=IntelIndicatorType.DOMAIN,
                pattern_value="api-evil-phish.xyz",
                scam_category=ScamCategory.PHISHING,
                campaign_id="camp_api",
                source_id="test:api",
            )
        )
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        priv_pem = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("utf-8")
        app.state.intel_keyring.add_key("api-k1", pub)

        client = TestClient(app)
        lookup_resp = client.get("/api/v1/intel/lookup", params={"value": "https://api-evil-phish.xyz/pay"})
        self.assertEqual(lookup_resp.status_code, 200)
        self.assertEqual(lookup_resp.json()["count"], 1)

        camp_resp = client.get("/api/v1/intel/campaigns")
        self.assertEqual(camp_resp.status_code, 200)
        self.assertEqual(camp_resp.json()["count"], 1)

        exp_resp = client.post(
            "/api/v1/intel/bundles/export",
            json={
                "private_key_pem": priv_pem,
                "key_id": "api-k1",
                "bundle_sequence": 1,
                "node_id": "local-node",
            },
        )
        self.assertEqual(exp_resp.status_code, 200)
        bundle_json = exp_resp.json()

        imp_resp = client.post("/api/v1/intel/bundles/import", json=bundle_json)
        self.assertEqual(imp_resp.status_code, 200)
        self.assertEqual(imp_resp.json()["imported"], 1)

        app_resp = client.post(
            "/api/v1/intel/appeals",
            json={"indicator_id": "ind_api_1", "reason": "Verified false alarm in QA."},
        )
        self.assertEqual(app_resp.status_code, 200)
        appeal_id = app_resp.json()["appeal_id"]

        res_resp = client.post(
            f"/api/v1/intel/appeals/{appeal_id}/resolve",
            json={"decision": "upheld_revoke"},
        )
        self.assertEqual(res_resp.status_code, 200)
        self.assertEqual(res_resp.json()["status"], "upheld_revoked")


if __name__ == "__main__":
    unittest.main()

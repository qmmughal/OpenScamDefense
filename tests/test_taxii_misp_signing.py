"""Tests for Milestone 4 HMAC signing, MISP exchange, and TAXII 2.1 endpoints."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.models import ScamCategory
from openscamdefense.protocol.misp_exchange import export_misp_event, import_misp_event
from openscamdefense.protocol.schema import (
    IndicatorType,
    ProvenanceMetadata,
    ThreatIndicatorRecord,
    VerificationStatus,
)
from openscamdefense.protocol.signing import (
    generate_ed25519_keypair,
    sign_indicator,
    sign_indicator_ed25519,
    verify_indicator_ed25519,
    verify_indicator_signature,
)


class TestTaxiiMispSigning(unittest.TestCase):
    def test_hmac_and_ed25519_signing_and_tamper_detection(self) -> None:
        key = b"test-signing-secret-key"
        rec = ThreatIndicatorRecord(
            indicator_type=IndicatorType.DOMAIN,
            pattern_value="paypa1-verify.xyz",
            scam_category=ScamCategory.PHISHING,
            description="Synthetic phishing domain",
            verification_status=VerificationStatus.VERIFIED,
            provenance=ProvenanceMetadata(source_id="osd-maintainers"),
        )
        signed = sign_indicator(rec, key)
        self.assertTrue(verify_indicator_signature(signed, key))

        tampered = signed.model_copy(update={"pattern_value": "paypal.com"})
        self.assertFalse(verify_indicator_signature(tampered, key))

        priv_bytes, pub_bytes = generate_ed25519_keypair()
        ed_signed = sign_indicator_ed25519(rec, priv_bytes)
        self.assertTrue(verify_indicator_ed25519(ed_signed, pub_bytes))
        ed_tampered = ed_signed.model_copy(update={"pattern_value": "paypal.com"})
        self.assertFalse(verify_indicator_ed25519(ed_tampered, pub_bytes))

    def test_misp_roundtrip_and_anti_pii_on_import(self) -> None:
        rec = ThreatIndicatorRecord(
            indicator_type=IndicatorType.URL,
            pattern_value="https://usps-redelivery-fee.top/track",
            scam_category=ScamCategory.IMPERSONATION,
            description="Synthetic parcel smishing URL",
            verification_status=VerificationStatus.VERIFIED,
            provenance=ProvenanceMetadata(source_id="osd-maintainers"),
        )
        misp_event = export_misp_event([rec])
        imported = import_misp_event(misp_event)
        self.assertEqual(len(imported), 1)
        self.assertEqual(imported[0].pattern_value, rec.pattern_value)
        self.assertEqual(imported[0].scam_category, ScamCategory.IMPERSONATION)

        bad_misp = {
            "Event": {
                "Attribute": [
                    {
                        "type": "domain",
                        "value": "victim@example.com",
                        "comment": "Should be rejected by anti-PII validator",
                    }
                ]
            }
        }
        with self.assertRaises(ValueError):
            import_misp_event(bad_misp)

    def test_taxii2_discovery_collections_and_authenticated_moderation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            app = create_app(
                db_path=Path(tmpdir) / "taxii.db",
                moderator_tokens={"tok-mod-1": "mod_1", "tok-mod-2": "mod_2"},
            )
            client = TestClient(app)

            disc = client.get("/taxii2/")
            self.assertEqual(disc.status_code, 200)
            self.assertIn("/taxii2/api1/", disc.json()["api_roots"])

            cols = client.get("/taxii2/api1/collections/")
            self.assertEqual(cols.status_code, 200)
            cid = cols.json()["collections"][0]["id"]

            # Submit and verify a community report by 2 distinct authenticated moderators
            sub = client.post(
                "/api/v1/community/reports",
                json={
                    "indicator_type": "domain",
                    "pattern_value": "chase-alert-verify.xyz",
                    "scam_category": "phishing",
                    "description": "Synthetic phishing domain for TAXII test",
                    "reporter_id": "reporter_a",
                },
            ).json()
            rid = sub["report_id"]

            # Unauthenticated review must be rejected (401)
            unauth = client.post(
                f"/api/v1/community/reports/{rid}/review",
                json={"decision": "approve"},
            )
            self.assertEqual(unauth.status_code, 401)

            bad_auth = client.post(
                f"/api/v1/community/reports/{rid}/review",
                headers={"X-OSD-Moderator-Token": "wrong-token"},
                json={"decision": "approve"},
            )
            self.assertEqual(bad_auth.status_code, 401)

            client.post(
                f"/api/v1/community/reports/{rid}/review",
                headers={"X-OSD-Moderator-Token": "tok-mod-1"},
                json={"decision": "approve"},
            )
            client.post(
                f"/api/v1/community/reports/{rid}/review",
                headers={"X-OSD-Moderator-Token": "tok-mod-2"},
                json={"decision": "approve"},
            )

            objs = client.get(f"/taxii2/api1/collections/{cid}/objects/")
            self.assertEqual(objs.status_code, 200)
            bundle = objs.json()
            self.assertEqual(bundle["type"], "bundle")
            self.assertEqual(len(bundle["objects"]), 1)
            self.assertIn("chase-alert-verify.xyz", bundle["objects"][0]["pattern"])


if __name__ == "__main__":
    unittest.main()

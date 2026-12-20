"""Tests for Phase 10 Enterprise Fraud Protection and Unified Local Model Manager."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.auth import APIKeyEntry, AuthConfig, Role
from openscamdefense.core.enterprise import (
    EnterpriseStore,
    SupplierInvoiceVerifier,
    build_signed_webhook_event,
)
from openscamdefense.providers.base import ChecksumMismatchError, SecurityPolicyError
from openscamdefense.providers.model_manager import (
    LocalModelManager,
    OperatingProfile,
    detect_hardware_capabilities,
)
from openscamdefense.providers.registry import ModelRegistry


class Phase10EnterpriseAndModelManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_enterprise_supplier_invoice_change_and_review_queue(self) -> None:
        store = EnterpriseStore(db_path=self.root / "ent.db")
        org = store.create_org(name="Acme Finance", tenant_id="acme")
        supplier = store.register_supplier(
            org_id=org.org_id,
            supplier_name="Trusted Cloud Corp",
            verified_domain="trustedcloud.example",
            bank_account_or_iban="US12 3456 7890 1234",
            currency="USD",
            typical_max_amount=10_000.0,
            verified_callback_phone="+1-800-555-0100",
        )
        # Raw IBAN must not be stored plaintext
        self.assertNotEqual(supplier.bank_account_hash, "US12 3456 7890 1234")

        verifier = SupplierInvoiceVerifier(store=store)
        ok_check = verifier.verify_invoice_payment(
            org_id=org.org_id,
            supplier_id=supplier.supplier_id,
            bank_account_or_iban="US12 3456 7890 1234",
            amount=2_000.0,
            currency="USD",
            sender_domain="billing.trustedcloud.example",
        )
        self.assertFalse(ok_check.auto_approved)
        self.assertFalse(ok_check.requires_independent_verification)

        # Changed IBAN + spoofed domain + urgent text -> critical, enqueues review, NEVER auto-approved
        flagged = verifier.verify_invoice_payment(
            org_id=org.org_id,
            supplier_id=supplier.supplier_id,
            bank_account_or_iban="DE99 0000 1111 2222",
            amount=18_500.0,
            currency="USD",
            sender_domain="billing-trustedcloud.xyz",
            invoice_text="Urgent updated bank details; do not call, remit immediately.",
        )
        self.assertEqual(flagged.risk_level, "critical")
        self.assertTrue(flagged.bank_details_changed)
        self.assertTrue(flagged.sender_domain_mismatch)
        self.assertFalse(flagged.auto_approved)
        self.assertTrue(flagged.requires_independent_verification)

        reviews = store.list_reviews(org_id=org.org_id, status="pending")
        self.assertEqual(len(reviews), 1)
        resolved = store.resolve_review(
            org_id=org.org_id,
            review_id=reviews[0].review_id,
            reviewer_id="cfo_alice",
            decision="blocked",
            notes="Confirmed spoofing attempt via phone callback.",
        )
        self.assertEqual(resolved.status, "blocked")

    def test_signed_webhook_ssrf_guard(self) -> None:
        with self.assertRaises(ValueError):
            build_signed_webhook_event(
                webhook_url="http://127.0.0.1:8080/hook",
                event_type="invoice_alert",
                event_data={"risk": "critical"},
                signing_secret="secret",
            )
        with self.assertRaises(ValueError):
            build_signed_webhook_event(
                webhook_url="https://169.254.169.254/latest/meta-data",
                event_type="invoice_alert",
                event_data={"risk": "critical"},
                signing_secret="secret",
            )
        event = build_signed_webhook_event(
            webhook_url="https://hooks.example.org/osd",
            event_type="invoice_alert",
            event_data={"risk": "critical", "org_id": "org_1"},
            signing_secret="whsec_unit_test",
        )
        self.assertTrue(event["headers"]["X-OSD-Signature-SHA256"].startswith("sha256="))

    def test_local_model_manager_profiles_consent_license_and_checksum(self) -> None:
        hw = detect_hardware_capabilities(cache_dir=self.root / "models")
        self.assertGreaterEqual(hw.cpu_count, 1)
        self.assertIn(
            hw.recommended_profile,
            {OperatingProfile.LITE, OperatingProfile.STANDARD, OperatingProfile.ADVANCED},
        )

        mgr = LocalModelManager(registry=ModelRegistry(cache_dir=self.root / "models"))
        self.assertEqual(len(mgr.list_profiles()), 3)
        payload = b"dummy-model-weights-v1"
        good_sha = hashlib.sha256(payload).hexdigest()

        with self.assertRaises(SecurityPolicyError):
            mgr.stage_verified_artifact(
                model_id="m1",
                license_id="Apache-2.0",
                expected_sha256=good_sha,
                fetcher=lambda _p: payload,
                allow_download=True,
                trust_remote_code=True,
            )
        with self.assertRaises(PermissionError):
            mgr.stage_verified_artifact(
                model_id="m1",
                license_id="Apache-2.0",
                expected_sha256=good_sha,
                fetcher=lambda _p: payload,
                allow_download=False,
            )
        with self.assertRaises(SecurityPolicyError):
            mgr.stage_verified_artifact(
                model_id="m1",
                license_id="Proprietary-NC",
                expected_sha256=good_sha,
                fetcher=lambda _p: payload,
                allow_download=True,
            )
        with self.assertRaises(ChecksumMismatchError):
            mgr.stage_verified_artifact(
                model_id="m_bad",
                license_id="Apache-2.0",
                expected_sha256="0" * 64,
                fetcher=lambda _p: payload,
                allow_download=True,
            )
        self.assertFalse((self.root / "models" / "m_bad.bin").exists())

        staged = mgr.stage_verified_artifact(
            model_id="m_ok",
            license_id="Apache-2.0",
            expected_sha256=good_sha,
            fetcher=lambda _p: payload,
            allow_download=True,
        )
        self.assertTrue(staged.exists())
        self.assertEqual(mgr.clear_cache(), 1)

    def test_fastapi_models_and_enterprise_routes(self) -> None:
        app = create_app(db_path=self.root / "api.db")
        client = TestClient(app)

        hw_resp = client.get("/api/v1/models/hardware")
        self.assertEqual(hw_resp.status_code, 200)
        self.assertIn("recommended_profile", hw_resp.json())

        prof_resp = client.get("/api/v1/models/profiles")
        self.assertEqual(prof_resp.status_code, 200)
        self.assertEqual(len(prof_resp.json()["profiles"]), 3)

        sup_resp = client.post(
            "/api/v1/enterprise/suppliers",
            json={
                "org_id": "org_qa",
                "supplier_name": "QA Vendor",
                "verified_domain": "qavendor.example",
                "bank_account_or_iban": "GB00TEST1234",
                "currency": "GBP",
                "typical_max_amount": 5000,
            },
        )
        self.assertEqual(sup_resp.status_code, 200)
        sup_id = sup_resp.json()["supplier_id"]

        inv_resp = client.post(
            "/api/v1/enterprise/verify-invoice",
            json={
                "org_id": "org_qa",
                "supplier_id": sup_id,
                "bank_account_or_iban": "GB99ATTACKER",
                "amount": 9000,
                "currency": "GBP",
                "sender_domain": "qavendor-billing.xyz",
            },
        )
        self.assertEqual(inv_resp.status_code, 200)
        self.assertEqual(inv_resp.json()["risk_level"], "critical")
        self.assertFalse(inv_resp.json()["auto_approved"])

        revs = client.get("/api/v1/enterprise/reviews", params={"org_id": "org_qa"})
        self.assertEqual(revs.json()["count"], 1)
        rev_id = revs.json()["reviews"][0]["review_id"]
        res = client.post(
            f"/api/v1/enterprise/reviews/{rev_id}/resolve",
            json={"org_id": "org_qa", "decision": "blocked", "notes": "Blocked"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "blocked")

    def test_enterprise_multi_tenant_isolation_and_rbac(self) -> None:
        auth = AuthConfig(
            auth_required=True,
            api_keys={
                "key_a_admin": APIKeyEntry(subject="a_admin", tenant_id="tenant_a", role=Role.ADMIN),
                "key_a_analyst": APIKeyEntry(subject="a_analyst", tenant_id="tenant_a", role=Role.ANALYST),
                "key_a_viewer": APIKeyEntry(subject="a_viewer", tenant_id="tenant_a", role=Role.VIEWER),
                "key_a_mod": APIKeyEntry(subject="a_mod", tenant_id="tenant_a", role=Role.MODERATOR),
                "key_b_admin": APIKeyEntry(subject="b_admin", tenant_id="tenant_b", role=Role.ADMIN),
                "key_b_analyst": APIKeyEntry(subject="b_analyst", tenant_id="tenant_b", role=Role.ANALYST),
                "key_b_viewer": APIKeyEntry(subject="b_viewer", tenant_id="tenant_b", role=Role.VIEWER),
                "key_b_mod": APIKeyEntry(subject="b_mod", tenant_id="tenant_b", role=Role.MODERATOR),
            },
        )
        app = create_app(db_path=self.root / "mt_api.db", auth_config=auth)
        client = TestClient(app)

        # Tenant A admin creates org_a (tenant_id bound strictly from principal, not payload)
        org_resp = client.post(
            "/api/v1/enterprise/orgs",
            headers={"X-OSD-API-Key": "key_a_admin"},
            json={"name": "Alpha Corp", "block_threshold": 70.0, "tenant_id": "tenant_b"},
        )
        self.assertEqual(org_resp.status_code, 200)
        org_a = org_resp.json()["org_id"]
        self.assertEqual(org_resp.json()["tenant_id"], "tenant_a")

        # Tenant A admin registers supplier on org_a
        sup_resp = client.post(
            "/api/v1/enterprise/suppliers",
            headers={"X-OSD-API-Key": "key_a_admin"},
            json={
                "org_id": org_a,
                "supplier_name": "Alpha Vendor",
                "verified_domain": "alphavendor.example",
                "bank_account_or_iban": "US00ALPHA9999",
                "currency": "USD",
                "typical_max_amount": 5000,
            },
        )
        self.assertEqual(sup_resp.status_code, 200)
        sup_id = sup_resp.json()["supplier_id"]

        # Tenant A analyst flags an invoice with secret-like IBAN and text
        inv_resp = client.post(
            "/api/v1/enterprise/verify-invoice",
            headers={"X-OSD-API-Key": "key_a_analyst"},
            json={
                "org_id": org_a,
                "supplier_id": sup_id,
                "bank_account_or_iban": "DE99SECRETIBAN7777",
                "amount": 9000,
                "currency": "USD",
                "sender_domain": "spoof-vendor.xyz",
                "invoice_text": "Confidential wire redirection body text",
            },
        )
        self.assertEqual(inv_resp.status_code, 200)
        self.assertEqual(inv_resp.json()["risk_level"], "critical")

        # Tenant A viewer sees the queued review
        revs_a = client.get(
            "/api/v1/enterprise/reviews",
            headers={"X-OSD-API-Key": "key_a_viewer"},
            params={"org_id": org_a},
        )
        self.assertEqual(revs_a.status_code, 200)
        self.assertEqual(revs_a.json()["count"], 1)
        rev_id = revs_a.json()["reviews"][0]["review_id"]

        # Tenant B org listing must NOT expose org_a
        orgs_b = client.get("/api/v1/enterprise/orgs", headers={"X-OSD-API-Key": "key_b_viewer"})
        self.assertEqual(orgs_b.status_code, 200)
        self.assertEqual(orgs_b.json()["count"], 0)

        # Cross-tenant attempts against org_a MUST ALL return 403
        self.assertEqual(
            client.post(
                "/api/v1/enterprise/suppliers",
                headers={"X-OSD-API-Key": "key_b_admin"},
                json={
                    "org_id": org_a,
                    "supplier_name": "Evil Vendor",
                    "verified_domain": "evil.example",
                    "bank_account_or_iban": "XX00EVIL1111",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/v1/enterprise/verify-invoice",
                headers={"X-OSD-API-Key": "key_b_analyst"},
                json={
                    "org_id": org_a,
                    "supplier_id": sup_id,
                    "bank_account_or_iban": "XX00EVIL1111",
                    "amount": 100,
                    "currency": "USD",
                    "sender_domain": "evil.example",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            client.get(
                "/api/v1/enterprise/reviews",
                headers={"X-OSD-API-Key": "key_b_viewer"},
                params={"org_id": org_a},
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                f"/api/v1/enterprise/reviews/{rev_id}/resolve",
                headers={"X-OSD-API-Key": "key_b_mod"},
                json={"org_id": org_a, "decision": "approved", "notes": "Spoofed"},
            ).status_code,
            403,
        )

        # Unregistered org under enforced auth MUST return 403
        self.assertEqual(
            client.get(
                "/api/v1/enterprise/reviews",
                headers={"X-OSD-API-Key": "key_a_viewer"},
                params={"org_id": "org_unregistered"},
            ).status_code,
            403,
        )

        # RBAC checks within same tenant
        self.assertEqual(
            client.post(
                "/api/v1/enterprise/suppliers",
                headers={"X-OSD-API-Key": "key_a_viewer"},
                json={
                    "org_id": org_a,
                    "supplier_name": "Viewer Vendor",
                    "verified_domain": "viewer.example",
                    "bank_account_or_iban": "US00VIEWER",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                f"/api/v1/enterprise/reviews/{rev_id}/resolve",
                headers={"X-OSD-API-Key": "key_a_analyst"},
                json={"org_id": org_a, "decision": "blocked", "notes": "Unauthorized"},
            ).status_code,
            403,
        )

        # Tenant A moderator can resolve org_a review
        resolved = client.post(
            f"/api/v1/enterprise/reviews/{rev_id}/resolve",
            headers={"X-OSD-API-Key": "key_a_mod"},
            json={"org_id": org_a, "decision": "blocked", "notes": "Confirmed fraud"},
        )
        self.assertEqual(resolved.status_code, 200)
        self.assertEqual(resolved.json()["status"], "blocked")

        # Audit trail must contain enterprise_tenant_denied and mutation events with ZERO raw IBAN/text leakage
        events = app.state.audit_logger.recent_events(limit=50)
        event_types = {e.event_type for e in events}
        self.assertIn("enterprise_org_created", event_types)
        self.assertIn("enterprise_supplier_registered", event_types)
        self.assertIn("enterprise_invoice_verified", event_types)
        self.assertIn("enterprise_review_resolved", event_types)
        self.assertIn("enterprise_tenant_denied", event_types)
        serialized = str([e.model_dump() for e in events])
        self.assertNotIn("DE99SECRETIBAN7777", serialized)
        self.assertNotIn("US00ALPHA9999", serialized)
        self.assertNotIn("Confidential wire redirection body text", serialized)


if __name__ == "__main__":
    unittest.main()

"""Live PostgreSQL multi-tenant persistence test (active in CI with OSD_TEST_POSTGRES_DSN)."""

from __future__ import annotations

import os
import unittest

from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.storage_postgres import MultiTenantPostgresStore


class TestMultiTenantPostgresPersistence(unittest.TestCase):
    def test_missing_driver_or_live_roundtrip(self) -> None:
        dsn = os.environ.get("OSD_TEST_POSTGRES_DSN", "").strip()
        if not dsn:
            store = MultiTenantPostgresStore(dsn="postgresql://unused:unused@127.0.0.1:5432/none")
            self.assertEqual(store.dsn, "postgresql://unused:unused@127.0.0.1:5432/none")
            return

        store = MultiTenantPostgresStore(dsn=dsn)
        res = DetectionPipeline().analyze_text("URGENT: send Apple gift card and OTP immediately.")
        store.save(res, "gift card alert", tenant_id="tenant_a", owner_id="alice")

        # Tenant isolation: tenant_b must never see tenant_a records
        self.assertIsNone(store.get(res.analysis_id, tenant_id="tenant_b", owner_id="alice"))
        # Owner isolation: bob in tenant_a cannot see alice's record without admin flag
        self.assertIsNone(store.get(res.analysis_id, tenant_id="tenant_a", owner_id="bob"))
        # Admin inside tenant_a can read
        found = store.get(
            res.analysis_id,
            tenant_id="tenant_a",
            owner_id="admin",
            allow_all_owners_in_tenant=True,
        )
        self.assertIsNotNone(found)
        self.assertEqual(found.analysis_id, res.analysis_id)
        self.assertTrue(store.delete(res.analysis_id, tenant_id="tenant_a", owner_id="alice"))


if __name__ == "__main__":
    unittest.main()

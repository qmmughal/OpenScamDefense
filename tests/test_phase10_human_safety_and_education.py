"""Tests for Phase 10 Family Protection, Recovery Assistant, and Education modules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.education import EducationModuleService, SQLiteEducationProgressStore
from openscamdefense.core.family import (
    FamilyProtectionSettings,
    TrustedContact,
    create_voluntary_share_bundle,
    simplify_risk_for_family,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.recovery import (
    RecoveryPrivacyError,
    RecoveryScenario,
    format_incident_summary_markdown,
    generate_recovery_plan,
)


class Phase10HumanSafetyAndEducationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_family_mode_blocks_surveillance_and_simplifies_warnings(self) -> None:
        with self.assertRaises(ValueError):
            FamilyProtectionSettings(surveillance_enabled=True)
        with self.assertRaises(ValueError):
            FamilyProtectionSettings(location_tracking_enabled=True)

        settings = FamilyProtectionSettings(
            large_text=True,
            voice_warnings_enabled=True,
            trusted_contacts=[TrustedContact(display_name="Daughter", relationship="family")],
        )
        self.assertFalse(settings.surveillance_enabled)

        res = DetectionPipeline().analyze_text(
            "URGENT: send Apple gift card and OTP immediately or account suspended."
        )
        simple = simplify_risk_for_family(res)
        self.assertIn("STOP", simple["headline"])
        self.assertIn("OpenScamDefense family alert", simple["speech_text"])

        with self.assertRaises(PermissionError):
            create_voluntary_share_bundle(res, helper_name="Daughter", user_consented=False)

        bundle = create_voluntary_share_bundle(res, helper_name="Daughter", user_consented=True)
        self.assertEqual(bundle["intended_helper"], "Daughter")
        self.assertNotIn("summary_note", bundle)

    def test_recovery_covers_all_8_scenarios_and_rejects_secrets(self) -> None:
        self.assertEqual(len(list(RecoveryScenario)), 8)
        for scenario in RecoveryScenario:
            plan = generate_recovery_plan(scenario.value, country_code="PK")
            self.assertGreater(len(plan.immediate_actions), 0)
            self.assertGreater(len(plan.reporting_resources), 0)
            md = format_incident_summary_markdown(plan)
            self.assertIn("no tool or service can guarantee recovery", md.lower())

        with self.assertRaises(RecoveryPrivacyError):
            generate_recovery_plan("shared_password", notes="My password is SuperSecretPassword123")

    def test_education_tracks_grading_and_local_progress_store(self) -> None:
        svc = EducationModuleService()
        all_items = svc.list_exercises("all")
        self.assertGreaterEqual(len(all_items), 5)
        self.assertGreaterEqual(len(svc.list_exercises("elderly")), 2)

        graded = svc.evaluate_answer("edu_emp_1", 1)
        self.assertTrue(graded["correct"])

        store = SQLiteEducationProgressStore(db_path=self.root / "edu.db")
        store.record_attempt("edu_emp_1", "employee", True)
        progress = store.get_progress()
        self.assertEqual(progress["completed"], 1)
        self.assertEqual(progress["correct_count"], 1)
        self.assertEqual(store.clear_progress(), 1)
        self.assertEqual(store.get_progress()["completed"], 0)

    def test_fastapi_family_recovery_education_routes(self) -> None:
        app = create_app(db_path=self.root / "h.db")
        client = TestClient(app)

        fam_resp = client.post(
            "/api/v1/family/simplify",
            json={"text": "Buy Apple gift card now and share OTP code."},
        )
        self.assertEqual(fam_resp.status_code, 200)
        self.assertIn("speech_text", fam_resp.json())

        sc_resp = client.get("/api/v1/recovery/scenarios")
        self.assertEqual(sc_resp.status_code, 200)
        self.assertEqual(len(sc_resp.json()["scenarios"]), 8)

        rec_resp = client.post(
            "/api/v1/recovery/plan",
            json={"scenario": "sent_money", "country_code": "US"},
        )
        self.assertEqual(rec_resp.status_code, 200)
        self.assertIn("markdown_summary", rec_resp.json())

        secret_resp = client.post(
            "/api/v1/recovery/plan",
            json={"scenario": "shared_otp", "notes": "otp=482910"},
        )
        self.assertEqual(secret_resp.status_code, 422)

        mod_resp = client.get("/api/v1/education/modules")
        self.assertEqual(mod_resp.status_code, 200)
        grade_resp = client.post(
            "/api/v1/education/grade",
            json={"exercise_id": "edu_gen_1", "selected_index": 1},
        )
        self.assertEqual(grade_resp.status_code, 200)
        self.assertTrue(grade_resp.json()["correct"])
        self.assertEqual(grade_resp.json()["progress"]["completed"], 1)


if __name__ == "__main__":
    unittest.main()

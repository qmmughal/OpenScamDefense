"""Tests for 13 global country packs, 19-language support, and country REST API routes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.country_packs import CountryPackDetector, CountryPackRegistry
from openscamdefense.core.i18n import SUPPORTED_LANGUAGES, detect_language_hint
from openscamdefense.core.models import AnalysisRequest, RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.core.models import InputType


class CountryPacksAndI18nTests(unittest.TestCase):
    def test_all_13_country_packs_load_cleanly(self) -> None:
        registry = CountryPackRegistry.load()
        codes = {pack.country_code for pack in registry.list_packs()}
        expected = {"PK", "IN", "US", "UK", "CA", "AU", "EU", "SA", "AE", "TR", "ID", "NG", "BR"}
        self.assertTrue(expected.issubset(codes), f"Missing country packs: {expected - codes}")

        pipeline = DetectionPipeline()
        for pack in registry.list_packs():
            self.assertGreater(len(pack.official_domains), 0, f"{pack.country_code} missing official_domains")
            self.assertGreater(len(pack.payment_systems), 0, f"{pack.country_code} missing payment_systems")
            self.assertGreater(len(pack.reporting_resources), 0, f"{pack.country_code} missing reporting_resources")
            self.assertGreater(len(pack.localized_warnings), 0, f"{pack.country_code} missing localized_warnings")
            self.assertGreater(len(pack.scam_rules), 0, f"{pack.country_code} missing scam_rules")
            self.assertGreater(len(pack.benign_test_cases), 0, f"{pack.country_code} missing benign_test_cases")
            for benign in pack.benign_test_cases:
                res = pipeline.analyze(AnalysisRequest(text=benign))
                self.assertEqual(
                    res.risk_category,
                    RiskCategory.LOW,
                    f"False positive on {pack.country_code} benign case: {benign}",
                )

    def test_country_pack_detector_flags_regional_scams(self) -> None:
        detector = CountryPackDetector()
        samples = [
            "BISP 8171 alert: your Jeeto Pakistan prize is ready, send Easypaisa MPIN and registration fee.",
            "PayID notification: Gumtree buyer says you must pay a PayID business upgrade fee to release refund.",
            "CBN BVN sync notification: pay clearance fee immediately or your OPay wallet will be blocked.",
            "Receita Federal taxa de alfândega pendente: envie código PIX imediato para liberar encomenda.",
        ]
        for msg in samples:
            out = detector.analyze(AnalysisContext(input_type=InputType.TEXT, raw_text=msg, normalized_text=msg))
            self.assertGreater(len(out.indicators), 0, f"Expected country-pack indicator for: {msg}")
            self.assertIn("Regional report channel", out.indicators[0].recommended_action or "")

    def test_19_priority_languages_and_script_hints(self) -> None:
        expected_codes = {
            "en", "es", "fr", "de", "pt", "ar", "ur", "ur-Latn",
            "hi", "hi-Latn", "id", "ru", "zh", "ja", "tr", "vi",
            "bn", "pa", "fa", "sw",
        }
        self.assertTrue(expected_codes.issubset(set(SUPPORTED_LANGUAGES)))
        self.assertEqual(detect_language_hint("আপনার বিকাশ অ্যাকাউন্ট বন্ধ"), "bn")
        self.assertEqual(detect_language_hint("ਤੁਹਾਡਾ ਬੈਂਕ ਖਾਤਾ ਬਲੌਕ ਹੋ ਗਿਆ"), "pa")
        self.assertEqual(detect_language_hint("حساب بانکی شما مسدود شده است و کد تایید ارسال کنید"), "fa")
        self.assertEqual(detect_language_hint("Tahadhari akaunti yako imefungwa tuma namba ya siri mpesa"), "sw")
        self.assertEqual(detect_language_hint("آپ کا اکاؤنٹ بند ہے او ٹی پی بتائیں"), "ur")
        self.assertEqual(detect_language_hint("आपका खाता बंद है ओटीपी बताएं"), "hi")

    def test_fastapi_countries_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(db_path=Path(tmp) / "h.db")
            client = TestClient(app)
            list_resp = client.get("/api/v1/countries")
            self.assertEqual(list_resp.status_code, 200)
            self.assertGreaterEqual(list_resp.json()["count"], 13)

            pk_resp = client.get("/api/v1/countries/pk")
            self.assertEqual(pk_resp.status_code, 200)
            self.assertEqual(pk_resp.json()["country_code"], "PK")
            self.assertIn("sbp.org.pk", pk_resp.json()["official_domains"])

            missing = client.get("/api/v1/countries/zz")
            self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()

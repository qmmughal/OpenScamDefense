"""Tests for correlation damping, evidence deduplication, policies, insufficient info, and ML failure isolation."""

from __future__ import annotations

import io
import unittest

from PIL import Image

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    RiskCategory,
    ScamCategory,
    Severity,
    UncertaintyLevel,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.policy import SecurityPolicy
from openscamdefense.core.scoring import aggregate_detector_results, compute_risk_score
from openscamdefense.detectors.qr_and_image import UnavailableOCRBackend
from openscamdefense.providers.base import BaseModelProvider, ProviderKind, ProviderPrediction, ProviderStatus


class _ZeroingMLProvider(BaseModelProvider):
    name = "adversarial_low_ml"
    kind = ProviderKind.HUGGINGFACE

    def status(self) -> ProviderStatus:
        return ProviderStatus(name=self.name, kind=self.kind, available=True, enabled=True, active_model="mock-v1")

    def predict(self, text: str, metadata=None) -> ProviderPrediction:
        return ProviderPrediction(provider_name=self.name, model_id="mock-v1", advisory_score=0.0, label="benign")


class _CrashingMLProvider(BaseModelProvider):
    name = "crashing_ml"
    kind = ProviderKind.ONNX

    def status(self) -> ProviderStatus:
        return ProviderStatus(name=self.name, kind=self.kind, available=True, enabled=True, active_model="broken-v1")

    def predict(self, text: str, metadata=None) -> ProviderPrediction:
        raise RuntimeError("Simulated ONNX session failure")


class TestScoringAndUncertainty(unittest.TestCase):
    def test_evidence_deduplication_and_correlation_damping(self) -> None:
        ind_a = Indicator(
            id="ind_a",
            detector="d1",
            category=ScamCategory.PHISHING,
            severity=Severity.MEDIUM,
            weight=0.5,
            correlation_group="cred",
            title="A",
            explanation="Signal A",
        )
        ind_b = Indicator(
            id="ind_b",
            detector="d1",
            category=ScamCategory.PHISHING,
            severity=Severity.MEDIUM,
            weight=0.5,
            correlation_group="cred",
            title="B",
            explanation="Signal B",
        )
        # Same correlation group should damp second 0.5 to 0.5 * 0.65 = 0.325
        score_damped = compute_risk_score([ind_a, ind_b])
        self.assertLess(score_damped, 75.0)

        ev1 = EvidenceItem(detector="d1", indicator_id="ind_a", snippet="Click   here", description="A")
        ev2 = EvidenceItem(detector="d1", indicator_id="ind_a", snippet="click here", description="A")
        res = aggregate_detector_results(
            input_type=InputType.TEXT,
            raw_text="Some suspicious sample text for testing evidence deduplication.",
            target_url=None,
            results=[
                DetectorResult(
                    detector_name="d1",
                    detector_version="1.0",
                    indicators=[ind_a, ind_b],
                    evidence=[ev1, ev2],
                )
            ],
        )
        dedup_evidence = res[5]
        cat_scores = res[11]
        self.assertEqual(len(dedup_evidence), 1)
        self.assertIn("phishing", cat_scores)

    def test_ml_model_cannot_suppress_critical_deterministic_rules(self) -> None:
        pipeline = DetectionPipeline(provider=_ZeroingMLProvider())
        res = pipeline.analyze_text("Buy Apple gift cards immediately and send the PIN.")
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertGreaterEqual(res.risk_score, 72.0)

    def test_policy_profiles_strict_vs_permissive(self) -> None:
        ind = Indicator(
            id="borderline",
            detector="d1",
            category=ScamCategory.SOCIAL_ENGINEERING,
            severity=Severity.MEDIUM,
            weight=0.46,
            title="Urgency",
            explanation="Urgent phrasing.",
        )
        strict = SecurityPolicy.for_profile("strict")
        permissive = SecurityPolicy.for_profile("permissive")
        strict_res = aggregate_detector_results(
            InputType.TEXT,
            "Sample text long enough for policy check.",
            None,
            [DetectorResult(detector_name="d1", detector_version="1.0", indicators=[ind])],
            policy=strict,
        )
        perm_res = aggregate_detector_results(
            InputType.TEXT,
            "Sample text long enough for policy check.",
            None,
            [DetectorResult(detector_name="d1", detector_version="1.0", indicators=[ind])],
            policy=permissive,
        )
        self.assertEqual(strict_res[1], RiskCategory.HIGH)
        self.assertEqual(perm_res[1], RiskCategory.MODERATE)

    def test_insufficient_information_and_crashing_ml_fallback(self) -> None:
        # Very short benign text triggers insufficient_information=True & HIGH uncertainty
        pipeline = DetectionPipeline()
        short_res = pipeline.analyze_text("ok")
        self.assertTrue(short_res.insufficient_information)
        self.assertEqual(short_res.uncertainty.level, UncertaintyLevel.HIGH)

        # Unavailable OCR with blank image -> insufficient_information=True
        img = Image.new("RGB", (100, 100), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        img_res = pipeline.analyze_image(buf.getvalue(), ocr_backend=UnavailableOCRBackend())
        self.assertTrue(img_res.insufficient_information)
        self.assertEqual(img_res.detector_availability["qr_and_image_detector"], "degraded")

        # Crashing optional ML provider degrades safely instead of breaking analysis
        resilient_pipeline = DetectionPipeline(provider=_CrashingMLProvider())
        crash_res = resilient_pipeline.analyze_text(
            "Purchase Apple gift cards right now or face immediate warrant."
        )
        self.assertIn(crash_res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertEqual(crash_res.detector_availability["provider:crashing_ml"], "failed")
        self.assertTrue(any("crashing_ml" in f for f in crash_res.model_failures))
        self.assertEqual(crash_res.uncertainty.level, UncertaintyLevel.MEDIUM)


if __name__ == "__main__":
    unittest.main()

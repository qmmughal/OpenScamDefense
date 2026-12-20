"""Integration tests for DetectionPipeline, scoring, uncertainty, and SQLite storage."""

import ast
import tempfile
import unittest
from pathlib import Path

from openscamdefense.core.models import (
    AnalysisRequest,
    InputType,
    RiskCategory,
    UncertaintyLevel,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.storage import SQLiteAnalysisStore
from openscamdefense.detectors.base import AnalysisContext, BaseDetector


class _BrokenDetector(BaseDetector):
    name = "broken_plugin"
    version = "0.0.1"

    def analyze(self, context: AnalysisContext):
        raise RuntimeError("Simulated plugin bug")


class TestPipelineAndScoring(unittest.TestCase):
    def test_combined_analysis_required_fields_and_non_calibrated_notice(self) -> None:
        pipeline = DetectionPipeline()
        res = pipeline.analyze(
            AnalysisRequest(
                text="URGENT: Your Coinbase wallet needs verification immediately.",
                url="https://coinbase-wallet-sync.xyz/recover",
            )
        )
        self.assertEqual(res.input_type, InputType.COMBINED)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertGreaterEqual(res.risk_score, 55.0)
        self.assertIn("NOT a calibrated probability", res.score_interpretation)
        self.assertTrue(any("LOW risk rating is never a guarantee" in lim for lim in res.limitations))
        self.assertIn("text_scam_detector", res.detector_versions)
        self.assertIn("offline_url_analyzer", res.detector_versions)
        self.assertTrue(len(res.recommended_actions) >= 1)

    def test_detector_exception_isolation_increases_uncertainty(self) -> None:
        pipeline = DetectionPipeline(detectors=[_BrokenDetector()])
        res = pipeline.analyze_text("Hello world, testing fault isolation.")
        self.assertEqual(res.risk_category, RiskCategory.LOW)
        self.assertEqual(res.uncertainty.level, UncertaintyLevel.HIGH)

    def test_opt_in_sqlite_persistence_and_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "history.db"
            store = SQLiteAnalysisStore(db_path=db_path)
            pipeline = DetectionPipeline(store=store)

            # Default save_to_history=False must not persist anything
            pipeline.analyze_text("Urgent: verify bank account now at http://198.51.100.1/login")
            self.assertEqual(len(store.list_recent()), 0)

            # Opt-in save_to_history=True persists with redacted PII preview
            saved = pipeline.analyze_text(
                "Contact alice@example.com or +1 555-234-5678 to verify your bank account.",
                save_to_history=True,
            )
            items = store.list_recent()
            self.assertEqual(len(items), 1)
            self.assertNotIn("alice@example.com", items[0].input_preview)
            self.assertIn("[REDACTED_EMAIL]", items[0].input_preview)

            fetched = store.get(saved.analysis_id)
            self.assertIsNotNone(fetched)
            self.assertTrue(store.delete(saved.analysis_id))
            self.assertIsNone(store.get(saved.analysis_id))

            pipeline.analyze_url("https://paypa1.xyz", save_to_history=True)
            self.assertEqual(store.clear_all(), 1)
            self.assertEqual(len(store.list_recent()), 0)

    def test_pipeline_has_no_duplicate_method_definitions(self) -> None:
        pipeline_path = Path(__file__).resolve().parents[1] / "core" / "pipeline.py"
        tree = ast.parse(pipeline_path.read_text(encoding="utf-8"), filename=str(pipeline_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                seen = set()
                duplicates = []
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name in seen:
                            duplicates.append(item.name)
                        seen.add(item.name)
                self.assertEqual(
                    duplicates,
                    [],
                    f"Class {node.name} defines duplicate methods: {duplicates}",
                )


if __name__ == "__main__":
    unittest.main()

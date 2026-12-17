"""Tests for OpenScamBench v4, PR-AUC/ECE/Brier metrics, PII redactor, split hygiene, and leaderboard."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from openscamdefense.benchmarks.leaderboard import run_leaderboard
from openscamdefense.benchmarks.pii_redactor import redact_text_pii, scrub_and_deduplicate_jsonl
from openscamdefense.benchmarks.runner import (
    BenchmarkSample,
    OpenScamBenchRunner,
    check_split_hygiene,
    compute_brier_score,
    compute_ece,
    compute_pr_auc,
)
from scripts.measure_language_capabilities import generate_language_report


class OpenScamBenchV4Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(__file__).resolve().parent.parent

    def test_metric_helpers_and_split_hygiene(self) -> None:
        auc = compute_pr_auc([1, 1, 0, 0], [0.9, 0.8, 0.2, 0.1])
        self.assertGreaterEqual(auc, 0.99)
        self.assertLessEqual(compute_brier_score([1, 0], [0.9, 0.1]), 0.02)
        self.assertLessEqual(compute_ece([1, 0], [0.9, 0.1]), 0.15)

        leaking_samples = [
            BenchmarkSample(
                sample_id="s1",
                split="train",
                input_type="text",
                content="verify your account at evil.xyz",
                url=None,
                label=1,
                category="phishing",
                language="en",
                adversarial=False,
                notes="",
                campaign_id="camp_shared",
                domain="evil-leaked.xyz",
            ),
            BenchmarkSample(
                sample_id="s2",
                split="eval",
                input_type="url",
                content=None,
                url="https://evil-leaked.xyz/login",
                label=1,
                category="phishing",
                language="en",
                adversarial=False,
                notes="",
                campaign_id="camp_shared",
            ),
        ]
        errors = check_split_hygiene(leaking_samples)
        self.assertEqual(len(errors), 2)

    def test_pii_redactor_scrubs_and_deduplicates(self) -> None:
        cleaned, changed = redact_text_pii("Contact john.doe@gmail.com or +1-415-555-0199 SSN 123-45-6789")
        self.assertTrue(changed)
        self.assertNotIn("john.doe@gmail.com", cleaned)
        self.assertNotIn("123-45-6789", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "raw.jsonl"
            out = Path(tmp) / "clean.jsonl"
            rows = [
                {"id": "1", "input_type": "text", "content": "Email me@real.org for prize", "label": 1},
                {"id": "2", "input_type": "text", "content": "Email me@real.org for prize", "label": 1},
            ]
            inp.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            stats = scrub_and_deduplicate_jsonl(inp, out)
            self.assertEqual(stats["input_rows"], 2)
            self.assertEqual(stats["written_rows"], 1)
            self.assertEqual(stats["duplicates_removed"], 1)
            self.assertNotIn("me@real.org", out.read_text(encoding="utf-8"))

    def test_v4_dataset_benchmark_and_leaderboard_generation(self) -> None:
        v4_path = self.root / "benchmarks" / "datasets" / "hard_negatives_and_multilingual_v4.jsonl"
        report = OpenScamBenchRunner(dataset_path=v4_path).run()
        self.assertGreaterEqual(report["total_samples"], 42)
        self.assertIn("pr_auc", report)
        self.assertIn("brier_score", report)
        self.assertIn("ece", report)
        self.assertEqual(report["false_positive_rate"], 0.0, f"Unexpected FP in v4: {report['misclassified']}")
        self.assertGreaterEqual(report["recall"], 0.95, f"Missed positive in v4: {report['misclassified']}")

        with tempfile.TemporaryDirectory() as tmp:
            lb_out = Path(tmp) / "LEADERBOARD.md"
            lang_out = Path(tmp) / "LANGUAGE_CAPABILITIES.md"
            reports = run_leaderboard(root=self.root, output_path=lb_out)
            self.assertEqual(len(reports), 4)
            self.assertIn("OpenScamBench Reproducible Leaderboard", lb_out.read_text(encoding="utf-8"))

            lang_summary = generate_language_report(root=self.root, output_path=lang_out)
            self.assertIn("bn", lang_summary)
            self.assertIn("Measured Language Capabilities", lang_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

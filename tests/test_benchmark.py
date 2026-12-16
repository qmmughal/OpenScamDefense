"""Tests for OpenScamBench evaluation framework and leakage prevention."""

import tempfile
import unittest
from pathlib import Path

from openscamdefense.benchmarks.runner import (
    DatasetLeakageError,
    OpenScamBenchRunner,
    load_benchmark_dataset,
)


class TestOpenScamBench(unittest.TestCase):
    def test_synthetic_eval_suite_runs_and_meets_mvp_quality_bar(self) -> None:
        runner = OpenScamBenchRunner()
        report = runner.run()
        self.assertGreaterEqual(report["total_samples"], 60)
        self.assertGreaterEqual(report["recall"], 0.85)
        self.assertLessEqual(report["false_positive_rate"], 0.10)
        self.assertGreaterEqual(report["precision"], 0.85)

    def test_detects_duplicate_sample_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dup_file = Path(tmpdir) / "dup.jsonl"
            line = '{"id": "a1", "split": "eval", "input_type": "text", "content": "Hello", "url": null, "label": 0, "category": "legitimate", "language": "en", "adversarial": false, "notes": ""}'
            dup_file.write_text(f"{line}\n{line}\n", encoding="utf-8")
            with self.assertRaises(DatasetLeakageError):
                load_benchmark_dataset(dup_file)


if __name__ == "__main__":
    unittest.main()

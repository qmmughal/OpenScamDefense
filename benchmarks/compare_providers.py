"""Compare RuleOnly, LocalStatistical, ONNX FP32, and ONNX INT8 with calibration metrics."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from openscamdefense.benchmarks.runner import (
    DEFAULT_DATASET_PATH,
    OpenScamBenchRunner,
    load_benchmark_dataset,
)
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.providers.local_statistical import LocalStatisticalProvider
from openscamdefense.providers.onnx_provider import ONNXProvider
from openscamdefense.providers.rule_only import RuleOnlyProvider


def compute_calibration_metrics(
    probs_and_labels: Sequence[Tuple[float, int]],
    num_bins: int = 10,
) -> Tuple[float, float]:
    """Compute 10-bin Expected Calibration Error (ECE) and Brier Score."""
    if not probs_and_labels:
        return 0.0, 0.0
    n = len(probs_and_labels)
    brier = sum((p - y) ** 2 for p, y in probs_and_labels) / n
    ece = 0.0
    for b in range(num_bins):
        lo = b / num_bins
        hi = (b + 1) / num_bins
        bucket = [
            (p, y)
            for p, y in probs_and_labels
            if (lo <= p < hi) or (b == num_bins - 1 and p == 1.0)
        ]
        if not bucket:
            continue
        avg_conf = sum(p for p, _ in bucket) / len(bucket)
        avg_acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_conf - avg_acc)
    return round(ece, 4), round(brier, 4)


def run_comparison() -> List[Dict[str, Any]]:
    v1_path = DEFAULT_DATASET_PATH
    v2_path = v1_path.parent / "synthetic_eval_v2.jsonl"

    providers = [
        ("RuleOnlyProvider", RuleOnlyProvider()),
        ("LocalStatisticalProvider", LocalStatisticalProvider()),
        ("ONNXProvider (FP32)", ONNXProvider(variant="fp32")),
        ("ONNXProvider (INT8)", ONNXProvider(variant="int8")),
    ]
    rows: List[Dict[str, Any]] = []
    for ds_label, ds_path in [("v1 (64 samples)", v1_path), ("v2 (40 samples)", v2_path)]:
        samples = load_benchmark_dataset(ds_path)
        for name, prov in providers:
            pipeline = DetectionPipeline(provider=prov)
            runner = OpenScamBenchRunner(dataset_path=ds_path, pipeline=pipeline)
            rep = runner.run()
            probs_and_labels = [
                (runner._evaluate_sample(s).risk_score / 100.0, s.label) for s in samples
            ]
            ece, brier = compute_calibration_metrics(probs_and_labels)
            rows.append(
                {
                    "dataset": ds_label,
                    "provider": name,
                    "accuracy": rep["accuracy"],
                    "precision": rep["precision"],
                    "recall": rep["recall"],
                    "f1_score": rep["f1_score"],
                    "fpr": rep["false_positive_rate"],
                    "ece": ece,
                    "brier": brier,
                    "mean_latency_ms": rep["mean_latency_ms"],
                    "p95_latency_ms": rep["p95_latency_ms"],
                }
            )
    return rows


def main() -> None:
    rows = run_comparison()
    lines = [
        "# OpenScamBench Provider & Calibration Comparison",
        "",
        "| Dataset | Provider | Accuracy | Precision | Recall | F1 | FPR | ECE (10-bin) | Brier Score | Mean Latency (ms) | P95 Latency (ms) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| {r['dataset']} | `{r['provider']}` | {r['accuracy']:.4f} | {r['precision']:.4f} | "
            f"{r['recall']:.4f} | {r['f1_score']:.4f} | {r['fpr']:.4f} | {r['ece']:.4f} | {r['brier']:.4f} | "
            f"{r['mean_latency_ms']} | {r['p95_latency_ms']} |"
        )
    lines.append("")
    out_path = Path(__file__).resolve().parent / "results" / "model_comparison.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Comparison report written to {out_path}")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

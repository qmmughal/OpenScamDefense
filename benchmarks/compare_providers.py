"""Compare RuleOnlyProvider, LocalStatisticalProvider, and ONNXProvider on OpenScamBench."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from openscamdefense.benchmarks.runner import DEFAULT_DATASET_PATH, OpenScamBenchRunner
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.providers.local_statistical import LocalStatisticalProvider
from openscamdefense.providers.onnx_provider import ONNXProvider
from openscamdefense.providers.rule_only import RuleOnlyProvider


def run_comparison() -> List[Dict[str, Any]]:
    v1_path = DEFAULT_DATASET_PATH
    v2_path = v1_path.parent / "synthetic_eval_v2.jsonl"

    providers = [
        ("RuleOnlyProvider", RuleOnlyProvider()),
        ("LocalStatisticalProvider", LocalStatisticalProvider()),
        ("ONNXProvider", ONNXProvider()),
    ]
    rows: List[Dict[str, Any]] = []
    for ds_label, ds_path in [("v1 (64 samples)", v1_path), ("v2 (40 samples)", v2_path)]:
        for name, prov in providers:
            pipeline = DetectionPipeline(provider=prov)
            rep = OpenScamBenchRunner(dataset_path=ds_path, pipeline=pipeline).run()
            rows.append(
                {
                    "dataset": ds_label,
                    "provider": name,
                    "accuracy": rep["accuracy"],
                    "precision": rep["precision"],
                    "recall": rep["recall"],
                    "f1_score": rep["f1_score"],
                    "fpr": rep["false_positive_rate"],
                    "mean_latency_ms": rep["mean_latency_ms"],
                    "p95_latency_ms": rep["p95_latency_ms"],
                }
            )
    return rows


def main() -> None:
    rows = run_comparison()
    lines = [
        "# OpenScamBench Provider Comparison",
        "",
        "| Dataset | Provider | Accuracy | Precision | Recall | F1 | FPR | Mean Latency (ms) | P95 Latency (ms) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| {r['dataset']} | `{r['provider']}` | {r['accuracy']:.4f} | {r['precision']:.4f} | "
            f"{r['recall']:.4f} | {r['f1_score']:.4f} | {r['fpr']:.4f} | {r['mean_latency_ms']} | {r['p95_latency_ms']} |"
        )
    lines.append("")
    out_path = Path(__file__).resolve().parent / "results" / "model_comparison.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Comparison report written to {out_path}")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

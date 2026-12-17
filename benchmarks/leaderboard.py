"""Reproducible OpenScamBench v1-v4 leaderboard generator."""

from __future__ import annotations

import argparse
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from openscamdefense import __version__
from openscamdefense.benchmarks.runner import OpenScamBenchRunner
from openscamdefense.core.pipeline import DetectionPipeline

_DEFAULT_DATASETS = [
    ("v1 (Core Text & URL)", Path("benchmarks/datasets/synthetic_eval_v1.jsonl")),
    ("v2 (Multilingual & Adversarial)", Path("benchmarks/datasets/synthetic_eval_v2.jsonl")),
    ("v3 (Multimodal & Audio/Email/QR)", Path("benchmarks/datasets/synthetic_eval_v3.jsonl")),
    ("v4 (19 Languages & Hard Negatives)", Path("benchmarks/datasets/hard_negatives_and_multilingual_v4.jsonl")),
]


def run_leaderboard(root: Path, output_path: Path) -> List[Dict[str, Any]]:
    """Run OpenScamBench across available datasets and write Markdown leaderboard."""
    pipeline = DetectionPipeline()
    reports: List[Dict[str, Any]] = []
    rows = []

    for label, rel_path in _DEFAULT_DATASETS:
        ds_path = root / rel_path
        if not ds_path.exists():
            continue
        rep = OpenScamBenchRunner(dataset_path=ds_path, pipeline=pipeline).run()
        rep["display_label"] = label
        reports.append(rep)
        rows.append(
            f"| {label} | `{ds_path.name}` | {rep['total_samples']} | "
            f"{rep['accuracy']:.4f} | {rep['precision']:.4f} | {rep['recall']:.4f} | "
            f"{rep['f1_score']:.4f} | {rep['pr_auc']:.4f} | {rep['brier_score']:.4f} | "
            f"{rep['ece']:.4f} | {rep['false_positive_rate']:.4f} | {rep['mean_latency_ms']:.2f} ms |"
        )

    lines = [
        "# OpenScamBench Reproducible Leaderboard",
        "",
        f"- **OpenScamDefense Version**: `{__version__}`",
        f"- **Generated At (UTC)**: `{datetime.now(timezone.utc).isoformat()}`",
        f"- **Python / Platform**: `Python {sys.version.split()[0]}` on `{platform.system()} {platform.release()} ({platform.machine()})`",
        "- **Configuration**: Rules-only baseline (`DetectionPipeline()`, CPU-only, offline, zero remote API calls)",
        "- **Dataset Labeling Note**: All rows below measure the labeled synthetic and sanitized hard-negative splits documented in `benchmarks/datasets/`; scores are reproducible on these suites and do not claim general real-world population accuracy.",
        "",
        "| Suite | Dataset | Samples | Accuracy | Precision | Recall | F1 | PR-AUC | Brier | ECE | Legitimate FPR | Mean Latency |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        *rows,
        "",
        "## Reproduce Locally",
        "",
        "```bash",
        "python -m openscamdefense.benchmarks.leaderboard --output benchmarks/results/LEADERBOARD.md",
        "```",
        "",
    ]

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate OpenScamBench reproducible leaderboard.")
    parser.add_argument(
        "--output",
        default="benchmarks/results/LEADERBOARD.md",
        help="Output Markdown leaderboard path",
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    out_path = root / args.output if not Path(args.output).is_absolute() else Path(args.output)
    run_leaderboard(root=root, output_path=out_path)
    print(f"Wrote OpenScamBench leaderboard to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

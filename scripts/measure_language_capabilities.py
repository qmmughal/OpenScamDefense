"""Measure honest per-language recall, false-positive rate, and sample counts across OpenScamBench."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from openscamdefense import __version__
from openscamdefense.benchmarks.runner import OpenScamBenchRunner
from openscamdefense.core.i18n import SUPPORTED_LANGUAGES
from openscamdefense.core.pipeline import DetectionPipeline


_LANGUAGE_NAMES: Dict[str, str] = {
    "en": "English",
    "es": "Spanish",
    "fr": "French",
    "de": "German",
    "pt": "Portuguese",
    "ar": "Arabic",
    "ur": "Urdu",
    "ur-Latn": "Roman Urdu",
    "hi": "Hindi",
    "hi-Latn": "Hinglish",
    "id": "Indonesian",
    "ru": "Russian",
    "zh": "Chinese",
    "ja": "Japanese",
    "tr": "Turkish",
    "vi": "Vietnamese",
    "bn": "Bengali",
    "pa": "Punjabi",
    "fa": "Persian",
    "sw": "Swahili",
}


def generate_language_report(root: Path, output_path: Path) -> Dict[str, Dict[str, Any]]:
    """Aggregate per-language performance across v1, v2, v3, and v4 benchmark suites."""
    pipeline = DetectionPipeline()
    aggregated: Dict[str, Dict[str, int]] = {}

    for rel in (
        "benchmarks/datasets/synthetic_eval_v1.jsonl",
        "benchmarks/datasets/synthetic_eval_v2.jsonl",
        "benchmarks/datasets/synthetic_eval_v3.jsonl",
        "benchmarks/datasets/hard_negatives_and_multilingual_v4.jsonl",
    ):
        ds_path = root / rel
        if not ds_path.exists():
            continue
        rep = OpenScamBenchRunner(dataset_path=ds_path, pipeline=pipeline).run()
        for lang, stats in rep["by_language"].items():
            cur = aggregated.setdefault(lang, {"total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0})
            for k in ("total", "tp", "fp", "tn", "fn"):
                cur[k] += int(stats[k])

    summary: Dict[str, Dict[str, Any]] = {}
    lines = [
        "# Measured Language Capabilities",
        "",
        f"- **OpenScamDefense Version**: `{__version__}`",
        f"- **Measured At (UTC)**: `{datetime.now(timezone.utc).isoformat()}`",
        "- **Methodology**: Measured directly against OpenScamBench `v1`–`v4` synthetic and sanitized hard-negative splits using `DetectionPipeline()` (offline rules-only baseline). Languages are only marked benchmarked where both positive scam cases and legitimate negative cases exist.",
        "",
        "| Language Code | Language Name | Samples (Pos / Neg) | Recall | Legitimate FPR | Status |",
        "| :--- | :--- | :--- | ---: | ---: | :--- |",
    ]

    for code in sorted(SUPPORTED_LANGUAGES):
        name = _LANGUAGE_NAMES.get(code, code)
        vals = aggregated.get(code, {"total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0})
        pos = vals["tp"] + vals["fn"]
        neg = vals["tn"] + vals["fp"]
        recall_str = f"{vals['tp'] / pos:.4f}" if pos > 0 else "N/A"
        fpr_str = f"{vals['fp'] / neg:.4f}" if neg > 0 else "N/A"
        status = "Benchmarked (Rule + Eval)" if (pos > 0 and neg > 0) else "Partial Eval"
        lines.append(
            f"| `{code}` | {name} | {vals['total']} ({pos} / {neg}) | {recall_str} | {fpr_str} | {status} |"
        )
        summary[code] = {
            "name": name,
            "total": vals["total"],
            "positives": pos,
            "negatives": neg,
            "recall": round(vals["tp"] / pos, 4) if pos > 0 else None,
            "fpr": round(vals["fp"] / neg, 4) if neg > 0 else None,
        }

    lines.append("")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure OpenScamDefense per-language benchmark capabilities.")
    parser.add_argument("--output", default="docs/LANGUAGE_CAPABILITIES.md")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    out = root / args.output if not Path(args.output).is_absolute() else Path(args.output)
    generate_language_report(root=root, output_path=out)
    print(f"Wrote measured language capabilities to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

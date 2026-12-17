"""OpenScamBench reproducible evaluation runner."""

from __future__ import annotations

import io
import json
import os
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import cv2
import psutil
from PIL import Image

from openscamdefense.core.models import AnalysisRequest, RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.qr_and_image import UnavailableOCRBackend

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "datasets" / "synthetic_eval_v1.jsonl"


@dataclass(frozen=True)
class BenchmarkSample:
    sample_id: str
    split: str
    input_type: str
    content: Optional[str]
    url: Optional[str]
    label: int
    category: str
    language: str
    adversarial: bool
    notes: str
    campaign_id: Optional[str] = None
    domain: Optional[str] = None
    timestamp: Optional[str] = None
    country: Optional[str] = None


class DatasetLeakageError(ValueError):
    """Raised when duplicate or leaking samples appear across splits."""


def compute_pr_auc(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Compute trapezoidal Precision-Recall AUC in pure Python without external ML deps."""
    total_pos = sum(1 for y in y_true if y == 1)
    if total_pos == 0 or len(y_true) == 0:
        return 0.0
    paired = sorted(zip(y_scores, y_true), key=lambda item: item[0], reverse=True)
    tp = 0
    fp = 0
    prev_recall = 0.0
    prev_prec = 1.0
    auc = 0.0
    for _, label in paired:
        if label == 1:
            tp += 1
        else:
            fp += 1
        recall = tp / total_pos
        precision = tp / (tp + fp)
        auc += (recall - prev_recall) * (precision + prev_prec) / 2.0
        prev_recall = recall
        prev_prec = precision
    return round(auc, 4)


def compute_brier_score(y_true: Sequence[int], y_scores: Sequence[float]) -> float:
    """Compute Brier score between binary labels and bounded [0,1] heuristic scores."""
    if not y_true:
        return 0.0
    sq_err = sum((float(score) - float(label)) ** 2 for label, score in zip(y_true, y_scores))
    return round(sq_err / len(y_true), 4)


def compute_ece(y_true: Sequence[int], y_scores: Sequence[float], n_bins: int = 10) -> float:
    """Compute Expected Calibration Error across equal-width score bins."""
    n = len(y_true)
    if n == 0:
        return 0.0
    ece = 0.0
    for idx in range(n_bins):
        low = idx / n_bins
        high = (idx + 1) / n_bins
        bucket = [
            (label, score)
            for label, score in zip(y_true, y_scores)
            if (low <= score < high) or (idx == n_bins - 1 and score == 1.0)
        ]
        if not bucket:
            continue
        avg_conf = sum(score for _, score in bucket) / len(bucket)
        avg_acc = sum(label for label, _ in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_acc - avg_conf)
    return round(ece, 4)


def check_split_hygiene(samples: Sequence[BenchmarkSample]) -> List[str]:
    """Detect text, domain, or campaign overlaps across distinct dataset splits."""
    errors: List[str] = []
    seen_fp_split: Dict[Tuple[str, str, str], str] = {}
    seen_campaign_split: Dict[str, str] = {}
    seen_domain_split: Dict[str, str] = {}

    for sample in samples:
        split = sample.split or "eval"
        fp = (
            sample.input_type,
            (sample.content or "").strip().lower(),
            (sample.url or "").strip().lower(),
        )
        if fp in seen_fp_split and seen_fp_split[fp] != split:
            errors.append(
                f"Sample '{sample.sample_id}' ({split}) overlaps content/url with split '{seen_fp_split[fp]}'."
            )
        seen_fp_split.setdefault(fp, split)

        if sample.campaign_id:
            cid = sample.campaign_id.strip().lower()
            if cid in seen_campaign_split and seen_campaign_split[cid] != split:
                errors.append(
                    f"Campaign '{cid}' leaks across splits ('{seen_campaign_split[cid]}' and '{split}')."
                )
            seen_campaign_split.setdefault(cid, split)

        dom = (sample.domain or "").strip().lower()
        if not dom and sample.url:
            try:
                dom = (urlparse(sample.url).hostname or "").strip().lower()
            except ValueError:
                dom = ""
        if dom:
            if dom in seen_domain_split and seen_domain_split[dom] != split:
                errors.append(
                    f"Domain '{dom}' leaks across splits ('{seen_domain_split[dom]}' and '{split}')."
                )
            seen_domain_split.setdefault(dom, split)
    return errors


def load_benchmark_dataset(dataset_path: Optional[Path] = None) -> List[BenchmarkSample]:
    """Load JSONL evaluation samples and enforce duplicate/leakage checks."""
    path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
    samples: List[BenchmarkSample] = []
    seen_fingerprints: Dict[Tuple[str, str, str], str] = {}

    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        obj = json.loads(stripped)
        fp = (
            str(obj.get("input_type", "")),
            (obj.get("content") or "").strip().lower(),
            (obj.get("url") or "").strip().lower(),
        )
        if fp in seen_fingerprints:
            raise DatasetLeakageError(
                f"Duplicate sample detected at line {line_no} (matches '{seen_fingerprints[fp]}')."
            )
        seen_fingerprints[fp] = str(obj["id"])
        samples.append(
            BenchmarkSample(
                sample_id=str(obj["id"]),
                split=str(obj.get("split", "eval")),
                input_type=str(obj["input_type"]),
                content=obj.get("content"),
                url=obj.get("url"),
                label=int(obj["label"]),
                category=str(obj["category"]),
                language=str(obj.get("language", "en")),
                adversarial=bool(obj.get("adversarial", False)),
                notes=str(obj.get("notes", "")),
                campaign_id=obj.get("campaign_id"),
                domain=obj.get("domain"),
                timestamp=obj.get("timestamp"),
                country=obj.get("country"),
            )
        )
    hygiene_errors = check_split_hygiene(samples)
    if hygiene_errors:
        raise DatasetLeakageError("; ".join(hygiene_errors))
    return samples


class OpenScamBenchRunner:
    """Evaluates a DetectionPipeline across OpenScamBench and produces reproducible metrics."""

    def __init__(
        self,
        dataset_path: Optional[Path] = None,
        pipeline: Optional[DetectionPipeline] = None,
        positive_threshold: RiskCategory = RiskCategory.MODERATE,
    ) -> None:
        self.dataset_path = Path(dataset_path) if dataset_path else DEFAULT_DATASET_PATH
        self.pipeline = pipeline or DetectionPipeline()
        self.positive_threshold = positive_threshold

    def _is_positive(self, category: RiskCategory) -> bool:
        if self.positive_threshold == RiskCategory.MODERATE:
            return category in {RiskCategory.MODERATE, RiskCategory.HIGH, RiskCategory.CRITICAL}
        return category in {RiskCategory.HIGH, RiskCategory.CRITICAL}

    def _evaluate_sample(self, sample: BenchmarkSample):
        if sample.input_type == "email":
            return self.pipeline.analyze_email(
                sample.content or "", language_hint=sample.language
            )
        if sample.input_type == "audio":
            return self.pipeline.analyze_audio_transcript(
                sample.content or "", language_hint=sample.language
            )
        if sample.input_type == "conversation":
            return self.pipeline.analyze_conversation(
                sample.content or "", language_hint=sample.language
            )
        if sample.input_type == "qr":
            enc = cv2.QRCodeEncoder.create()
            mat = enc.encode(sample.url or sample.content or "")
            padded = cv2.copyMakeBorder(mat, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
            resized = cv2.resize(padded, (256, 256), interpolation=cv2.INTER_NEAREST)
            buf = io.BytesIO()
            Image.fromarray(resized).convert("RGB").save(buf, format="PNG")
            return self.pipeline.analyze_image(
                buf.getvalue(),
                ocr_backend=UnavailableOCRBackend(),
                language_hint=sample.language,
            )
        req = AnalysisRequest(text=sample.content, url=sample.url, language_hint=sample.language)
        return self.pipeline.analyze(req)

    def run(self) -> Dict[str, Any]:
        samples = load_benchmark_dataset(self.dataset_path)
        latencies_ms: List[float] = []

        tp = fp = tn = fn = 0
        category_stats: Dict[str, Dict[str, int]] = {}
        language_stats: Dict[str, Dict[str, int]] = {}
        y_true: List[int] = []
        y_scores: List[float] = []
        adv_total = adv_tp = 0
        multi_total = multi_tp = 0
        misclassified: List[Dict[str, Any]] = []

        for sample in samples:
            t0 = time.perf_counter()
            res = self._evaluate_sample(sample)
            elapsed = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed)

            pred = 1 if self._is_positive(res.risk_category) else 0
            y_true.append(sample.label)
            y_scores.append(max(0.0, min(1.0, float(res.risk_score) / 100.0)))

            if sample.label == 1 and pred == 1:
                tp += 1
            elif sample.label == 0 and pred == 1:
                fp += 1
                misclassified.append(
                    {
                        "id": sample.sample_id,
                        "type": "false_positive",
                        "category": sample.category,
                        "language": sample.language,
                        "risk_score": res.risk_score,
                        "risk_category": res.risk_category.value,
                    }
                )
            elif sample.label == 0 and pred == 0:
                tn += 1
            else:
                fn += 1
                misclassified.append(
                    {
                        "id": sample.sample_id,
                        "type": "false_negative",
                        "category": sample.category,
                        "language": sample.language,
                        "risk_score": res.risk_score,
                        "risk_category": res.risk_category.value,
                    }
                )

            cat_entry = category_stats.setdefault(sample.category, {"total": 0, "correct": 0})
            cat_entry["total"] += 1
            if pred == sample.label:
                cat_entry["correct"] += 1

            lang_entry = language_stats.setdefault(
                sample.language, {"total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0}
            )
            lang_entry["total"] += 1
            if sample.label == 1 and pred == 1:
                lang_entry["tp"] += 1
            elif sample.label == 0 and pred == 1:
                lang_entry["fp"] += 1
            elif sample.label == 0 and pred == 0:
                lang_entry["tn"] += 1
            else:
                lang_entry["fn"] += 1

            if sample.adversarial and sample.label == 1:
                adv_total += 1
                if pred == 1:
                    adv_tp += 1

            if sample.language != "en" and sample.label == 1:
                multi_total += 1
                if pred == 1:
                    multi_tp += 1

        total = len(samples)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        accuracy = (tp + tn) / total if total > 0 else 0.0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

        sorted_lat = sorted(latencies_ms)
        p95_idx = min(len(sorted_lat) - 1, max(0, int(0.95 * len(sorted_lat)) - 1)) if sorted_lat else 0
        rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)

        per_category_accuracy = {
            cat: round(vals["correct"] / vals["total"], 4)
            for cat, vals in sorted(category_stats.items())
        }
        by_language: Dict[str, Dict[str, Any]] = {}
        for lang, vals in sorted(language_stats.items()):
            pos = vals["tp"] + vals["fn"]
            neg = vals["tn"] + vals["fp"]
            by_language[lang] = {
                "total": vals["total"],
                "positives": pos,
                "negatives": neg,
                "tp": vals["tp"],
                "fp": vals["fp"],
                "tn": vals["tn"],
                "fn": vals["fn"],
                "recall": round(vals["tp"] / pos, 4) if pos > 0 else None,
                "fpr": round(vals["fp"] / neg, 4) if neg > 0 else None,
            }

        return {
            "dataset_name": self.dataset_path.name,
            "total_samples": total,
            "positives": tp + fn,
            "negatives": tn + fp,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "pr_auc": compute_pr_auc(y_true, y_scores),
            "ece": compute_ece(y_true, y_scores),
            "brier_score": compute_brier_score(y_true, y_scores),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
            "legitimate_fpr": round(fpr, 4),
            "adversarial_recall": round(adv_tp / adv_total, 4) if adv_total else None,
            "multilingual_recall": round(multi_tp / multi_total, 4) if multi_total else None,
            "mean_latency_ms": round(statistics.mean(latencies_ms), 3) if latencies_ms else 0.0,
            "p50_latency_ms": round(statistics.median(latencies_ms), 3) if latencies_ms else 0.0,
            "p95_latency_ms": round(sorted_lat[p95_idx], 3) if sorted_lat else 0.0,
            "rss_memory_mb": rss_mb,
            "per_category_accuracy": per_category_accuracy,
            "by_language": by_language,
            "misclassified": misclassified,
            "detector_versions": {d.name: d.version for d in self.pipeline.detectors},
        }


def format_benchmark_markdown(report: Dict[str, Any]) -> str:
    """Render an observed OpenScamBench report dictionary into Markdown."""
    lines = [
        f"# OpenScamBench Report — `{report['dataset_name']}`",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Samples | {report['total_samples']} ({report['positives']} scam, {report['negatives']} legitimate) |",
        f"| Confusion Matrix | TP={report['tp']}, FP={report['fp']}, TN={report['tn']}, FN={report['fn']} |",
        f"| Accuracy | {report['accuracy']:.4f} |",
        f"| Precision | {report['precision']:.4f} |",
        f"| Recall | {report['recall']:.4f} |",
        f"| F1 Score | {report['f1_score']:.4f} |",
        f"| PR-AUC | {report['pr_auc']:.4f} |",
        f"| Brier Score / ECE | {report['brier_score']:.4f} / {report['ece']:.4f} |",
        f"| False-Positive Rate (Legitimate FPR) | {report['false_positive_rate']:.4f} |",
        f"| False-Negative Rate | {report['false_negative_rate']:.4f} |",
        f"| Adversarial Recall | {report['adversarial_recall']} |",
        f"| Multilingual Scam Recall | {report['multilingual_recall']} |",
        f"| Latency (Mean / P50 / P95 ms) | {report['mean_latency_ms']} / {report['p50_latency_ms']} / {report['p95_latency_ms']} ms |",
        f"| Process RSS Memory | {report['rss_memory_mb']} MB |",
        "",
        "## Per-Category Accuracy",
        "",
        "| Category | Accuracy |",
        "| :--- | :--- |",
    ]
    for cat, val in report["per_category_accuracy"].items():
        lines.append(f"| `{cat}` | {val:.4f} |")

    lines.extend(["", "## Misclassified Cases", ""])
    if not report["misclassified"]:
        lines.append("- None on this synthetic evaluation split.")
    else:
        for item in report["misclassified"]:
            lines.append(f"- `{item['id']}` ({item['type']}, `{item['category']}`): score={item['risk_score']}")
    lines.append("")
    return "\n".join(lines)

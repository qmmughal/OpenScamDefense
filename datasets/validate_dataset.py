"""Privacy, deduplication, and train/eval leakage validator for JSONL datasets."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Iterable, Set, Tuple

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def validate_jsonl_dataset(path: Path, seen_global: Set[str] | None = None) -> Tuple[int, list[str]]:
    """Validate a JSONL dataset for schema, duplicates, and accidental PII."""
    errors: list[str] = []
    local_seen: Set[str] = set()
    count = 0

    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        raw = line.strip()
        if not raw:
            continue
        count += 1
        try:
            row = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"{path.name}:{lineno}: Invalid JSON ({exc})")
            continue

        text_val = (row.get("content") or row.get("text") or "").strip()
        url_val = (row.get("url") or "").strip()
        input_type_val = str(row.get("input_type") or "text").strip().lower()
        is_synthetic_email = input_type_val == "email"

        if not is_synthetic_email and text_val and _EMAIL_RE.search(text_val):
            errors.append(f"{path.name}:{lineno}: Possible personal email address found.")
        for field_val in (text_val, url_val):
            if _SSN_RE.search(field_val):
                errors.append(f"{path.name}:{lineno}: Possible SSN pattern found.")
            if _CARD_RE.search(field_val):
                errors.append(f"{path.name}:{lineno}: Possible payment card number found.")

        fp = f"{input_type_val}||{text_val.lower()}||{url_val.lower()}"
        if fp in local_seen:
            errors.append(f"{path.name}:{lineno}: Duplicate sample within file.")
        local_seen.add(fp)
        if seen_global is not None:
            if fp in seen_global:
                errors.append(f"{path.name}:{lineno}: Cross-dataset leakage detected.")
            seen_global.add(fp)

    return count, errors


def main(paths: Iterable[str]) -> int:
    root = Path(__file__).resolve().parent.parent
    targets = (
        [Path(p) for p in paths]
        if list(paths)
        else [
            root / "models" / "synthetic_train_v1.jsonl",
            root / "benchmarks" / "datasets" / "synthetic_eval_v1.jsonl",
            root / "benchmarks" / "datasets" / "synthetic_eval_v2.jsonl",
            root / "benchmarks" / "datasets" / "synthetic_eval_v3.jsonl",
            root / "benchmarks" / "datasets" / "hard_negatives_and_multilingual_v4.jsonl",
        ]
    )

    seen_train: Set[str] = set()
    all_errors: list[str] = []
    for target in targets:
        if not target.exists():
            continue
        # Check train vs eval leakage specifically
        scope = seen_train if "train" in target.name else None
        count, errs = validate_jsonl_dataset(target, seen_global=scope)
        all_errors.extend(errs)
        print(f"Validated {target.name}: {count} samples, {len(errs)} error(s)")

    # Cross-check train against eval files
    train_file = root / "models" / "synthetic_train_v1.jsonl"
    if train_file.exists():
        train_fps = {
            f"{(json.loads(l).get('text') or '').strip().lower()}||"
            for l in train_file.read_text(encoding="utf-8").splitlines()
            if l.strip()
        }
        for eval_file in (
            root / "benchmarks" / "datasets" / "synthetic_eval_v1.jsonl",
            root / "benchmarks" / "datasets" / "synthetic_eval_v2.jsonl",
            root / "benchmarks" / "datasets" / "synthetic_eval_v3.jsonl",
            root / "benchmarks" / "datasets" / "hard_negatives_and_multilingual_v4.jsonl",
        ):
            if not eval_file.exists():
                continue
            for lineno, l in enumerate(eval_file.read_text(encoding="utf-8").splitlines(), start=1):
                if not l.strip():
                    continue
                row = json.loads(l)
                fp = f"{(row.get('content') or '').strip().lower()}||{(row.get('url') or '').strip().lower()}"
                if fp in train_fps:
                    all_errors.append(f"{eval_file.name}:{lineno}: Overlaps with synthetic_train_v1.jsonl")

    if all_errors:
        for err in all_errors:
            print("ERROR:", err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

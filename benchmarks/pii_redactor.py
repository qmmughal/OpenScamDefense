"""Privacy-preserving PII redaction and exact deduplication pipeline for JSONL datasets."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Set, Tuple

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s\-().]{6,}\d)(?!\w)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SECRET_TOKEN_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{16,})\b")


def redact_text_pii(text: str, *, allow_synthetic_email: bool = False) -> Tuple[str, bool]:
    """Redact potential PII and secrets in text, returning (cleaned_text, modified)."""
    if not text:
        return "", False
    cleaned = _SSN_RE.sub("[REDACTED_SSN]", text)
    cleaned = _CARD_RE.sub("[REDACTED_CARD]", cleaned)
    cleaned = _SECRET_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    if not allow_synthetic_email:
        cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned, cleaned != text


def redact_record(row: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    """Scrub PII fields from one dataset record without altering label/metadata semantics."""
    updated = dict(row)
    input_type = str(updated.get("input_type") or "text").strip().lower()
    is_email = input_type == "email"
    modified = False

    for key in ("content", "text"):
        val = updated.get(key)
        if isinstance(val, str) and val:
            cleaned, changed = redact_text_pii(val, allow_synthetic_email=is_email)
            updated[key] = cleaned
            modified = modified or changed
    return updated, modified


def scrub_and_deduplicate_jsonl(input_path: Path, output_path: Path) -> Dict[str, int]:
    """Read raw JSONL rows, strip PII, deduplicate fingerprints, and write sanitized JSONL."""
    seen: Set[str] = set()
    written_rows = 0
    duplicates_removed = 0
    records_redacted = 0
    input_rows = 0
    out_lines = []

    for raw_line in input_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        input_rows += 1
        row = json.loads(stripped)
        cleaned, was_redacted = redact_record(row)
        if was_redacted:
            records_redacted += 1

        text_val = (cleaned.get("content") or cleaned.get("text") or "").strip().lower()
        url_val = (cleaned.get("url") or "").strip().lower()
        input_type = str(cleaned.get("input_type") or "text").strip().lower()
        fp = f"{input_type}||{text_val}||{url_val}"
        if fp in seen:
            duplicates_removed += 1
            continue
        seen.add(fp)
        out_lines.append(json.dumps(cleaned, ensure_ascii=False))
        written_rows += 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
    return {
        "input_rows": input_rows,
        "written_rows": written_rows,
        "duplicates_removed": duplicates_removed,
        "records_redacted": records_redacted,
    }

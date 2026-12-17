"""Static security & secret-hygiene scanner for OpenScamDefense repository files."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_SKIP_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "dist",
    "release",
    "__pycache__",
    ".pytest_cache",
    "openscamdefense.egg-info",
}

_TEXT_EXTENSIONS = {
    ".py", ".ts", ".tsx", ".js", ".mjs", ".json", ".jsonl",
    ".md", ".yml", ".yaml", ".toml", ".html", ".css", ".txt",
}

_SECRET_PATTERNS = [
    ("PyPI API token", re.compile(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}")),
    ("GitHub classic/fine-grained PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PEM Private Key header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
]


def scan_repo(root: Path = ROOT) -> list[str]:
    findings: list[str] = []
    for path in root.rglob("*"):
        if path.is_dir():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in _TEXT_EXTENSIONS:
            continue
        if path.name == "security_hygiene_check.py":
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        rel = path.relative_to(root).as_posix()
        for label, pat in _SECRET_PATTERNS:
            if pat.search(content):
                findings.append(f"{rel}: matched {label}")

    # Enforce security policy invariant: providers/hf_provider.py must never enable remote code execution
    hf_provider = (root / "providers" / "hf_provider.py").read_text(encoding="utf-8")
    if re.search(r"from_pretrained\([^)]*trust_remote_code\s*=\s*True", hf_provider):
        findings.append("providers/hf_provider.py: forbidden trust_remote_code=True in from_pretrained")
    if "trust_remote_code=False" not in hf_provider:
        findings.append("providers/hf_provider.py: missing explicit trust_remote_code=False")

    return findings


def main() -> int:
    findings = scan_repo()
    if findings:
        for f in findings:
            print("SECURITY HYGIENE ERROR:", f, file=sys.stderr)
        return 1
    print("Security hygiene check passed (0 leaked secrets, trust_remote_code=False invariant intact).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

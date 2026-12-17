"""Canonical cross-platform scam detection rules, schemas, and compiler."""

from pathlib import Path

RULES_ROOT = Path(__file__).resolve().parent
__all__ = ["RULES_ROOT"]

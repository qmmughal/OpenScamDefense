"""Canonical JSON rule loader, validator, dependency/expiry resolver, and Ed25519 signing."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from openscamdefense.core.models import ScamCategory, Severity
from openscamdefense.core.security import validate_regex_safety


def _default_rules_root() -> Path:
    # Support both editable source checkout (<root>/rules) and packaged wheel (openscamdefense/rules)
    pkg_rules = Path(__file__).resolve().parents[1] / "rules"
    if pkg_rules.exists():
        return pkg_rules
    repo_rules = Path(__file__).resolve().parents[2] / "rules"
    return repo_rules


@dataclass(frozen=True)
class CanonicalRule:
    """Validated cross-platform rule loaded from a canonical JSON bundle."""

    rule_id: str
    version: str
    category: ScamCategory
    severity: Severity
    weight: float
    title: str
    explanation: str
    recommended_action: str
    patterns: Tuple[Pattern[str], ...]
    raw_patterns: Tuple[str, ...]
    negative_patterns: Tuple[Pattern[str], ...] = ()
    raw_negative_patterns: Tuple[str, ...] = ()
    correlation_group: Optional[str] = None
    languages: Tuple[str, ...] = ()
    depends_on: Tuple[str, ...] = ()
    expires_at: Optional[datetime] = None
    localized_warnings: Optional[Dict[str, str]] = None


def _canonical_payload_bytes(bundle_dict: Dict[str, object]) -> bytes:
    unsigned = {k: v for k, v in bundle_dict.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_rule_bundle(
    bundle_dict: Dict[str, object],
    private_key_pem: str,
    key_id: str = "osd-rules-ed25519-v1",
) -> Dict[str, object]:
    """Attach an Ed25519 signature over canonical rule bundle contents."""
    key = load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key for rule bundle signing.")
    sig = key.sign(_canonical_payload_bytes(bundle_dict))
    signed = dict(bundle_dict)
    signed["signature"] = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }
    return signed


def verify_rule_bundle(bundle_dict: Dict[str, object], public_key_pem: str) -> bool:
    """Verify Ed25519 signature on a canonical rule bundle."""
    sig_block = bundle_dict.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("algorithm") != "ed25519":
        return False
    sig_b64 = sig_block.get("signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    pub = load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(pub, Ed25519PublicKey):
        return False
    try:
        pub.verify(base64.b64decode(sig_b64.encode("ascii")), _canonical_payload_bytes(bundle_dict))
        return True
    except (InvalidSignature, ValueError):
        return False


def _parse_iso_dt(raw: object) -> Optional[datetime]:
    if raw is None or not isinstance(raw, str) or not raw.strip():
        return None
    dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def parse_rule_bundle(
    bundle_dict: Dict[str, object],
    now: Optional[datetime] = None,
) -> List[CanonicalRule]:
    """Validate and compile a canonical JSON rule bundle dict into CanonicalRule objects."""
    if bundle_dict.get("schema_version") != "1.0.0":
        raise ValueError(f"Unsupported rule bundle schema_version: {bundle_dict.get('schema_version')}")

    current_time = now or datetime.now(timezone.utc)
    named_guards: Dict[str, Tuple[str, ...]] = {}
    for k, v in bundle_dict.items():
        if k.endswith("_guards") and isinstance(v, list):
            guard_strs: List[str] = []
            for pat in v:
                validate_regex_safety(str(pat))
                guard_strs.append(str(pat))
            named_guards[k] = tuple(guard_strs)

    raw_rules = bundle_dict.get("rules")
    if not isinstance(raw_rules, list):
        raise ValueError("Rule bundle 'rules' must be a list.")

    parsed: List[CanonicalRule] = []
    for entry in raw_rules:
        if not isinstance(entry, dict):
            raise ValueError("Each rule entry must be an object.")
        expires_at = _parse_iso_dt(entry.get("expires_at"))
        if expires_at is not None and expires_at <= current_time:
            continue

        pat_strs = [str(p) for p in entry.get("patterns", [])]
        if not pat_strs:
            raise ValueError(f"Rule '{entry.get('id')}' has no patterns.")
        for p in pat_strs:
            validate_regex_safety(p)

        neg_strs: List[str] = []
        ref = entry.get("negative_patterns_ref")
        if isinstance(ref, str) and ref in named_guards:
            neg_strs.extend(named_guards[ref])
        for p in entry.get("negative_patterns", []) or []:
            validate_regex_safety(str(p))
            neg_strs.append(str(p))

        parsed.append(
            CanonicalRule(
                rule_id=str(entry["id"]),
                version=str(entry["version"]),
                category=ScamCategory(str(entry["category"])),
                severity=Severity(str(entry["severity"])),
                weight=float(entry["weight"]),
                title=str(entry["title"]),
                explanation=str(entry["explanation"]),
                recommended_action=str(entry["recommended_action"]),
                patterns=tuple(re.compile(p, re.IGNORECASE) for p in pat_strs),
                raw_patterns=tuple(pat_strs),
                negative_patterns=tuple(re.compile(p, re.IGNORECASE) for p in neg_strs),
                raw_negative_patterns=tuple(neg_strs),
                correlation_group=(
                    str(entry["correlation_group"])
                    if entry.get("correlation_group")
                    else None
                ),
                languages=tuple(str(l) for l in entry.get("languages", []) or []),
                depends_on=tuple(str(d) for d in entry.get("depends_on", []) or []),
                expires_at=expires_at,
                localized_warnings=(
                    {str(k): str(v) for k, v in entry["localized_warnings"].items()}
                    if isinstance(entry.get("localized_warnings"), dict)
                    else None
                ),
            )
        )

    present_ids = {r.rule_id for r in parsed}
    return [r for r in parsed if all(dep in present_ids for dep in r.depends_on)]


def load_canonical_text_rules(
    rules_root: Optional[Path] = None,
    bundle_rel_paths: Sequence[str] = (
        "common/core_text_rules.json",
        "payments/payment_indicators.json",
        "specialized/fraud_modules.json",
        "languages/multilingual_cues.json",
    ),
    now: Optional[datetime] = None,
) -> Tuple[CanonicalRule, ...]:
    """Load default canonical text/payment/multilingual rule bundles."""
    root = rules_root or _default_rules_root()
    rules: List[CanonicalRule] = []
    seen_ids = set()
    for rel in bundle_rel_paths:
        path = root / rel
        data = json.loads(path.read_text(encoding="utf-8"))
        for rule in parse_rule_bundle(data, now=now):
            if rule.rule_id not in seen_ids:
                seen_ids.add(rule.rule_id)
                rules.append(rule)
    return tuple(rules)


def load_brand_bundle(rules_root: Optional[Path] = None) -> Dict[str, object]:
    """Load protected brands, shorteners, suspicious TLDs, and confusable mappings."""
    root = rules_root or _default_rules_root()
    return json.loads((root / "brands" / "protected_brands.json").read_text(encoding="utf-8"))

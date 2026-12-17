"""Offline-capable feed parsers and consent-gated ingestion for OpenPhish, URLhaus, and PhishTank."""

from __future__ import annotations

import csv
import io
import json
from typing import List, Tuple

from openscamdefense.core.models import ScamCategory
from openscamdefense.intelligence.store import (
    IntelIndicator,
    IntelIndicatorType,
    IntelPolicyError,
    LocalIntelDB,
)


def parse_openphish_lines(feed_text: str) -> List[IntelIndicator]:
    """Parse OpenPhish plain-text phishing feed lines locally."""
    out: List[IntelIndicator] = []
    for line in (feed_text or "").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        out.append(
            IntelIndicator(
                indicator_type=IntelIndicatorType.URL,
                pattern_value=url,
                scam_category=ScamCategory.PHISHING,
                source_id="feed:openphish",
                source_reliability=0.82,
                confidence=0.80,
            )
        )
    return out


def parse_urlhaus_csv(csv_text: str) -> List[IntelIndicator]:
    """Parse abuse.ch URLhaus CSV rows locally (skipping comment lines starting with '#')."""
    filtered_lines = [ln for ln in (csv_text or "").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not filtered_lines:
        return []
    reader = csv.reader(io.StringIO("\n".join(filtered_lines)))
    out: List[IntelIndicator] = []
    for row in reader:
        if len(row) < 3:
            continue
        url = row[2].strip().strip('"')
        if not url.startswith(("http://", "https://")):
            continue
        threat = row[4].strip() if len(row) >= 5 else "malicious_url"
        out.append(
            IntelIndicator(
                indicator_type=IntelIndicatorType.URL,
                pattern_value=url,
                scam_category=ScamCategory.SUSPICIOUS_URL,
                campaign_id=f"urlhaus:{threat[:40]}" if threat else None,
                source_id="feed:urlhaus",
                source_reliability=0.85,
                confidence=0.82,
            )
        )
    return out


def parse_phishtank_json(json_text: str) -> List[IntelIndicator]:
    """Parse PhishTank verified-online JSON array locally."""
    data = json.loads(json_text or "[]")
    if not isinstance(data, list):
        return []
    out: List[IntelIndicator] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        if not url:
            continue
        verified = str(entry.get("verified") or "yes").lower() == "yes"
        target = str(entry.get("target") or "").strip() or None
        out.append(
            IntelIndicator(
                indicator_type=IntelIndicatorType.URL,
                pattern_value=url,
                scam_category=ScamCategory.PHISHING,
                brand_target=target,
                source_id="feed:phishtank",
                source_reliability=0.84,
                confidence=0.85 if verified else 0.60,
            )
        )
    return out


def ingest_feed_records(
    db: LocalIntelDB,
    records: List[IntelIndicator],
) -> Tuple[int, int]:
    """Ingest parsed feed records into LocalIntelDB, skipping PII or protected-domain entries cleanly."""
    accepted = 0
    rejected = 0
    for rec in records:
        try:
            db.upsert_indicator(rec)
            accepted += 1
        except IntelPolicyError:
            rejected += 1
    return accepted, rejected

"""Moderated community threat-intelligence store with anti-poisoning controls."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Iterator, List, Optional
from urllib.parse import urlparse
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.models import ScamCategory
from openscamdefense.detectors.url_analyzer import OFFICIAL_REGISTRABLE_DOMAINS, _extract_registrable_domain
from openscamdefense.protocol.schema import (
    IndicatorType,
    ProvenanceMetadata,
    ThreatIndicatorRecord,
    VerificationStatus,
)


class ModerationError(ValueError):
    """Raised when a community submission or moderation transition violates safety rules."""


class CommunityReportStatus(str, Enum):
    SUBMITTED = "submitted"
    UNDER_REVIEW = "under_review"
    VERIFIED = "verified"
    REJECTED = "rejected"
    REVOKED = "revoked"


class CommunityReportSubmission(BaseModel):
    indicator_type: IndicatorType
    pattern_value: str = Field(..., min_length=3, max_length=1024)
    scam_category: ScamCategory
    description: str = Field(..., min_length=8, max_length=500)
    reporter_id: str = Field(..., min_length=2, max_length=80)


class CommunityReportRecord(BaseModel):
    report_id: str
    indicator_type: IndicatorType
    pattern_value: str
    scam_category: ScamCategory
    description: str
    reporter_id: str
    status: CommunityReportStatus
    approvals: List[str] = Field(default_factory=list)
    rejections: List[str] = Field(default_factory=list)
    revocation_reason: Optional[str] = None
    created_at: datetime
    updated_at: datetime


def default_community_db_path() -> Path:
    env_path = os.environ.get("OSD_COMMUNITY_DB_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".openscamdefense" / "community.db"


class CommunityReportStore:
    """SQLite-backed moderated community report store with anti-poisoning guards."""

    REQUIRED_QUORUM = 2

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_community_db_path()
        self._initialized = False

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if not self._initialized:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            if not self._initialized:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS community_reports (
                        report_id TEXT PRIMARY KEY,
                        pattern_value TEXT NOT NULL,
                        status TEXT NOT NULL,
                        record_json TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
                self._initialized = True
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _guard_against_official_domain_poisoning(
        self, indicator_type: IndicatorType, pattern_value: str
    ) -> None:
        if indicator_type in {IndicatorType.DOMAIN, IndicatorType.URL}:
            candidate = pattern_value.strip().lower()
            host = (
                urlparse(candidate if "://" in candidate else f"https://{candidate}").hostname
                or candidate
            )
            reg = _extract_registrable_domain(host)
            if reg in OFFICIAL_REGISTRABLE_DOMAINS:
                raise ModerationError(
                    f"Refusing community report targeting protected official domain '{reg}'."
                )

    def submit(self, sub: CommunityReportSubmission) -> CommunityReportRecord:
        # 1. Reuse ThreatIndicatorRecord strict anti-PII validator
        validated = ThreatIndicatorRecord(
            indicator_type=sub.indicator_type,
            pattern_value=sub.pattern_value.strip(),
            scam_category=sub.scam_category,
            description=sub.description.strip(),
            provenance=ProvenanceMetadata(
                source_id=sub.reporter_id, source_type="community_reporter"
            ),
        )
        # 2. Prevent poisoning against official trusted domains
        self._guard_against_official_domain_poisoning(
            validated.indicator_type, validated.pattern_value
        )

        now = datetime.now(timezone.utc)
        rec = CommunityReportRecord(
            report_id=f"rep_{uuid4().hex[:12]}",
            indicator_type=validated.indicator_type,
            pattern_value=validated.pattern_value,
            scam_category=validated.scam_category,
            description=validated.description,
            reporter_id=sub.reporter_id,
            status=CommunityReportStatus.SUBMITTED,
            created_at=now,
            updated_at=now,
        )
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO community_reports (report_id, pattern_value, status, record_json) VALUES (?, ?, ?, ?)",
                (rec.report_id, rec.pattern_value.lower(), rec.status.value, rec.model_dump_json()),
            )
        return rec

    def list_reports(
        self, status: Optional[CommunityReportStatus] = None, limit: int = 100
    ) -> List[CommunityReportRecord]:
        if not self._initialized and not self.db_path.exists():
            return []
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT record_json FROM community_reports WHERE status = ? LIMIT ?",
                    (status.value, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT record_json FROM community_reports LIMIT ?", (limit,)
                ).fetchall()
        return [CommunityReportRecord.model_validate_json(r["record_json"]) for r in rows]

    def get(self, report_id: str) -> Optional[CommunityReportRecord]:
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM community_reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
        return CommunityReportRecord.model_validate_json(row["record_json"]) if row else None

    def review(
        self, report_id: str, reviewer_id: str, decision: str
    ) -> CommunityReportRecord:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT record_json FROM community_reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
            if not row:
                raise ModerationError(f"Report '{report_id}' not found.")
            rec = CommunityReportRecord.model_validate_json(row["record_json"])
            if rec.status in {CommunityReportStatus.REJECTED, CommunityReportStatus.REVOKED}:
                raise ModerationError(f"Report '{report_id}' is already closed ({rec.status.value}).")
            if reviewer_id == rec.reporter_id:
                raise ModerationError("Self-approval by original reporter is forbidden.")
            if reviewer_id in rec.approvals or reviewer_id in rec.rejections:
                raise ModerationError(f"Reviewer '{reviewer_id}' has already voted on this report.")

            decision_l = decision.strip().lower()
            if decision_l == "approve":
                rec.approvals.append(reviewer_id)
                rec.status = (
                    CommunityReportStatus.VERIFIED
                    if len(rec.approvals) >= self.REQUIRED_QUORUM
                    else CommunityReportStatus.UNDER_REVIEW
                )
            elif decision_l == "reject":
                rec.rejections.append(reviewer_id)
                rec.status = CommunityReportStatus.REJECTED
            else:
                raise ModerationError("Decision must be 'approve' or 'reject'.")

            rec.updated_at = datetime.now(timezone.utc)
            conn.execute(
                "UPDATE community_reports SET status = ?, record_json = ? WHERE report_id = ?",
                (rec.status.value, rec.model_dump_json(), rec.report_id),
            )
            return rec

    def revoke(self, report_id: str, reason: str) -> CommunityReportRecord:
        if not reason or len(reason.strip()) < 5:
            raise ModerationError("Revocation requires a clear reason (at least 5 characters).")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT record_json FROM community_reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
            if not row:
                raise ModerationError(f"Report '{report_id}' not found.")
            rec = CommunityReportRecord.model_validate_json(row["record_json"])
            rec.status = CommunityReportStatus.REVOKED
            rec.revocation_reason = reason.strip()
            rec.updated_at = datetime.now(timezone.utc)
            conn.execute(
                "UPDATE community_reports SET status = ?, record_json = ? WHERE report_id = ?",
                (rec.status.value, rec.model_dump_json(), rec.report_id),
            )
            return rec

    def export_verified_indicators(self) -> List[ThreatIndicatorRecord]:
        """Convert quorum-verified, non-revoked reports into ThreatIndicatorRecords."""
        out: List[ThreatIndicatorRecord] = []
        for rec in self.list_reports(status=CommunityReportStatus.VERIFIED, limit=500):
            out.append(
                ThreatIndicatorRecord(
                    indicator_id=f"indicator--{rec.report_id}",
                    indicator_type=rec.indicator_type,
                    pattern_value=rec.pattern_value,
                    scam_category=rec.scam_category,
                    description=rec.description,
                    verification_status=VerificationStatus.VERIFIED,
                    provenance=ProvenanceMetadata(
                        source_id=f"community-quorum({','.join(rec.approvals)})",
                        source_type="moderated_community",
                    ),
                )
            )
        return out

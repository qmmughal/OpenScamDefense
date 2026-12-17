"""Local SQLite OpenScamIntel store with anti-PII, anti-poisoning, atomic conflict resolution, and appeals."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence, Set
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.domain_parser import OfflinePublicSuffixList, normalize_and_parse_url
from openscamdefense.core.models import ScamCategory
from openscamdefense.core.rule_engine import _default_rules_root, load_brand_bundle
from openscamdefense.core.security import redact_sensitive_text

_EMAIL_PII_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_PII_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s\-().]{7,}\d)(?!\w)")
_LONG_DIGIT_PII_RE = re.compile(r"\b\d{9,19}\b")
_URL_STRIP_RE = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)


class IntelPolicyError(ValueError):
    """Raised when an indicator violates anti-PII, protected-domain, or schema controls."""


class IntelIndicatorType(str, Enum):
    DOMAIN = "domain"
    URL = "url"
    TEMPLATE_FINGERPRINT = "template_fingerprint"
    BRAND_IMPERSONATION = "brand_impersonation"
    INFRASTRUCTURE = "infrastructure"


class IntelIndicator(BaseModel):
    """Normalized defensive threat-intelligence record (never contains victim PII)."""

    indicator_id: str = Field(default_factory=lambda: f"osdintel_{uuid4().hex[:14]}")
    indicator_type: IntelIndicatorType
    pattern_value: str = Field(..., min_length=3, max_length=1024)
    normalized_value: str = ""
    scam_category: ScamCategory
    brand_target: Optional[str] = None
    campaign_id: Optional[str] = None
    source_id: str = Field(..., min_length=2, max_length=120)
    source_reliability: float = Field(default=0.7, ge=0.0, le=1.0)
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(days=90)
    )
    revoked: bool = False
    revocation_reason: Optional[str] = None
    version_seq: int = 0


class AppealRecord(BaseModel):
    """Dispute / false-positive appeal lifecycle record."""

    appeal_id: str = Field(default_factory=lambda: f"appeal_{uuid4().hex[:12]}")
    indicator_id: str
    appellant_id: str = Field(..., min_length=2, max_length=120)
    reason: str = Field(..., min_length=5, max_length=500)
    status: str = "open"
    resolved_by: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def compute_template_fingerprint(text: str) -> str:
    """Compute a deterministic privacy-preserving template hash over scrubbed text."""
    scrubbed = _URL_STRIP_RE.sub(" [URL] ", text or "")
    scrubbed = redact_sensitive_text(scrubbed, max_length=2000)
    normalized = " ".join(re.findall(r"[a-z0-9\[\]_]+", scrubbed.lower()))
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"tmpl_{digest}"


def _load_protected_official_domains() -> Set[str]:
    protected: Set[str] = set()
    brand_bundle = load_brand_bundle()
    for dom in brand_bundle.get("protected_domains", {}):  # type: ignore[union-attr]
        protected.add(str(dom).lower())
    countries_dir = _default_rules_root() / "countries"
    if countries_dir.exists():
        for cp in countries_dir.glob("*.json"):
            if cp.name == "schema.json":
                continue
            try:
                data = json.loads(cp.read_text(encoding="utf-8"))
                for dom in data.get("official_domains", []):
                    protected.add(str(dom).lower())
            except (ValueError, OSError):
                continue
    return protected


def _normalize_indicator_value(ind_type: IntelIndicatorType, raw: str, psl: OfflinePublicSuffixList) -> str:
    val = raw.strip()
    if ind_type in {IntelIndicatorType.DOMAIN, IntelIndicatorType.URL}:
        parsed = normalize_and_parse_url(val, psl=psl)
        if ind_type == IntelIndicatorType.DOMAIN:
            return parsed.unicode_host or val.lower()
        return f"{parsed.unicode_host}{parsed.path}".lower() if parsed.unicode_host else val.lower()
    return val.lower()


def _assert_no_pii(text: str) -> None:
    if _EMAIL_PII_RE.search(text):
        raise IntelPolicyError("Refused indicator containing an email address (anti-PII invariant).")
    if _LONG_DIGIT_PII_RE.search(text):
        raise IntelPolicyError("Refused indicator containing a long account/card/ID number (anti-PII).")
    if _PHONE_PII_RE.search(text):
        raise IntelPolicyError("Refused indicator containing a phone number (anti-PII invariant).")


def default_intel_db_path() -> Path:
    env_path = os.environ.get("OSD_INTEL_DB_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".openscamdefense" / "intel.db"


class LocalIntelDB:
    """Offline SQLite threat-intelligence repository with atomic moderation and rollback tracking."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_intel_db_path()
        self._psl = OfflinePublicSuffixList.from_default()
        self._protected_domains = _load_protected_official_domains()
        self._initialized = False

    def refresh_protected_domains(self) -> None:
        self._protected_domains = _load_protected_official_domains()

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
                    CREATE TABLE IF NOT EXISTS intel_indicators (
                        indicator_id TEXT PRIMARY KEY,
                        indicator_type TEXT NOT NULL,
                        normalized_value TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0,
                        version_seq INTEGER NOT NULL,
                        record_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_intel_lookup ON intel_indicators (indicator_type, normalized_value)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_intel_seq ON intel_indicators (version_seq)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS node_sync_state (
                        node_id TEXT PRIMARY KEY,
                        last_sequence INTEGER NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS intel_appeals (
                        appeal_id TEXT PRIMARY KEY,
                        indicator_id TEXT NOT NULL,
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

    def _validate_indicator(self, indicator: IntelIndicator) -> IntelIndicator:
        _assert_no_pii(indicator.pattern_value)
        norm = _normalize_indicator_value(indicator.indicator_type, indicator.pattern_value, self._psl)
        if indicator.indicator_type in {IntelIndicatorType.DOMAIN, IntelIndicatorType.URL}:
            parsed = normalize_and_parse_url(indicator.pattern_value, psl=self._psl)
            reg = parsed.registrable_domain
            if reg in self._protected_domains:
                raise IntelPolicyError(
                    f"Anti-poisoning guard rejected protected official domain '{reg}'."
                )
        return indicator.model_copy(update={"normalized_value": norm})

    def _next_seq(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(MAX(version_seq), 0) AS m FROM intel_indicators").fetchone()
        return int(row["m"]) + 1

    def upsert_indicator(self, indicator: IntelIndicator) -> IntelIndicator:
        """Insert or update an indicator atomically with score-weighted conflict resolution."""
        clean = self._validate_indicator(indicator)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return self._upsert_in_tx(conn, clean)

    def _upsert_in_tx(self, conn: sqlite3.Connection, clean: IntelIndicator) -> IntelIndicator:
        existing_row = conn.execute(
            "SELECT record_json FROM intel_indicators WHERE indicator_id = ? OR (indicator_type = ? AND normalized_value = ?)",
            (clean.indicator_id, clean.indicator_type.value, clean.normalized_value),
        ).fetchone()
        next_seq = self._next_seq(conn)

        if existing_row:
            existing = IntelIndicator.model_validate_json(existing_row["record_json"])
            # Conflict resolution: revocations always win; otherwise higher reliability * confidence wins
            if existing.revoked and not clean.revoked:
                return existing
            if not clean.revoked:
                new_rank = clean.source_reliability * clean.confidence
                old_rank = existing.source_reliability * existing.confidence
                if new_rank < old_rank and clean.expires_at <= existing.expires_at:
                    return existing
            merged = clean.model_copy(update={"indicator_id": existing.indicator_id, "version_seq": next_seq})
            conn.execute(
                """
                UPDATE intel_indicators
                SET normalized_value = ?, expires_at = ?, revoked = ?, version_seq = ?, record_json = ?
                WHERE indicator_id = ?
                """,
                (
                    merged.normalized_value,
                    merged.expires_at.isoformat(),
                    1 if merged.revoked else 0,
                    merged.version_seq,
                    merged.model_dump_json(),
                    merged.indicator_id,
                ),
            )
            return merged

        stored = clean.model_copy(update={"version_seq": next_seq})
        conn.execute(
            """
            INSERT INTO intel_indicators
            (indicator_id, indicator_type, normalized_value, expires_at, revoked, version_seq, record_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stored.indicator_id,
                stored.indicator_type.value,
                stored.normalized_value,
                stored.expires_at.isoformat(),
                1 if stored.revoked else 0,
                stored.version_seq,
                stored.model_dump_json(),
            ),
        )
        return stored

    def revoke_indicator(self, indicator_id: str, reason: str) -> IntelIndicator:
        if len((reason or "").strip()) < 5:
            raise IntelPolicyError("Revocation requires a reason (>= 5 chars).")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT record_json FROM intel_indicators WHERE indicator_id = ?",
                (indicator_id,),
            ).fetchone()
            if not row:
                raise IntelPolicyError(f"Indicator '{indicator_id}' not found.")
            existing = IntelIndicator.model_validate_json(row["record_json"])
            updated = existing.model_copy(
                update={
                    "revoked": True,
                    "revocation_reason": reason.strip(),
                    "version_seq": self._next_seq(conn),
                }
            )
            conn.execute(
                "UPDATE intel_indicators SET revoked = 1, version_seq = ?, record_json = ? WHERE indicator_id = ?",
                (updated.version_seq, updated.model_dump_json(), updated.indicator_id),
            )
            return updated

    def submit_appeal(self, indicator_id: str, appellant_id: str, reason: str) -> AppealRecord:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT indicator_id FROM intel_indicators WHERE indicator_id = ?",
                (indicator_id,),
            ).fetchone()
            if not row:
                raise IntelPolicyError(f"Indicator '{indicator_id}' not found.")
            appeal = AppealRecord(indicator_id=indicator_id, appellant_id=appellant_id, reason=reason)
            conn.execute(
                "INSERT INTO intel_appeals (appeal_id, indicator_id, status, record_json) VALUES (?, ?, ?, ?)",
                (appeal.appeal_id, appeal.indicator_id, appeal.status, appeal.model_dump_json()),
            )
            return appeal

    def resolve_appeal(self, appeal_id: str, reviewer_id: str, uphold: bool) -> AppealRecord:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT record_json FROM intel_appeals WHERE appeal_id = ?",
                (appeal_id,),
            ).fetchone()
            if not row:
                raise IntelPolicyError(f"Appeal '{appeal_id}' not found.")
            appeal = AppealRecord.model_validate_json(row["record_json"])
            new_status = "upheld_revoked" if uphold else "rejected"
            updated_appeal = appeal.model_copy(
                update={
                    "status": new_status,
                    "resolved_by": reviewer_id,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            conn.execute(
                "UPDATE intel_appeals SET status = ?, record_json = ? WHERE appeal_id = ?",
                (new_status, updated_appeal.model_dump_json(), appeal_id),
            )
            if uphold:
                ind_row = conn.execute(
                    "SELECT record_json FROM intel_indicators WHERE indicator_id = ?",
                    (appeal.indicator_id,),
                ).fetchone()
                if ind_row:
                    ind = IntelIndicator.model_validate_json(ind_row["record_json"])
                    revoked = ind.model_copy(
                        update={
                            "revoked": True,
                            "revocation_reason": f"Appeal {appeal_id} upheld by {reviewer_id}: {appeal.reason}",
                            "version_seq": self._next_seq(conn),
                        }
                    )
                    conn.execute(
                        "UPDATE intel_indicators SET revoked = 1, version_seq = ?, record_json = ? WHERE indicator_id = ?",
                        (revoked.version_seq, revoked.model_dump_json(), revoked.indicator_id),
                    )
            return updated_appeal

    def list_indicators(
        self,
        include_revoked: bool = False,
        include_expired: bool = False,
        since_seq: int = 0,
        limit: int = 1000,
    ) -> List[IntelIndicator]:
        if not self._initialized and not self.db_path.exists():
            return []
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT record_json FROM intel_indicators WHERE version_seq > ? ORDER BY version_seq ASC LIMIT ?",
                (since_seq, max(1, min(limit, 10_000))),
            ).fetchall()
        out: List[IntelIndicator] = []
        for r in rows:
            ind = IntelIndicator.model_validate_json(r["record_json"])
            if not include_revoked and ind.revoked:
                continue
            if not include_expired and ind.expires_at <= now:
                continue
            out.append(ind)
        return out

    def match_offline(
        self,
        text: str = "",
        urls: Sequence[str] = (),
    ) -> List[IntelIndicator]:
        """Match untrusted text/URLs against local active, non-expired, non-revoked indicators offline."""
        if not self._initialized and not self.db_path.exists():
            return []
        lookup_keys: List[tuple[str, str]] = []
        for u in urls:
            parsed = normalize_and_parse_url(u, psl=self._psl)
            if parsed.unicode_host:
                lookup_keys.append((IntelIndicatorType.DOMAIN.value, parsed.unicode_host))
                lookup_keys.append((IntelIndicatorType.DOMAIN.value, parsed.registrable_domain))
                lookup_keys.append((IntelIndicatorType.URL.value, f"{parsed.unicode_host}{parsed.path}".lower()))
        if text.strip():
            fp = compute_template_fingerprint(text)
            lookup_keys.append((IntelIndicatorType.TEMPLATE_FINGERPRINT.value, fp))

        if not lookup_keys:
            return []

        now = datetime.now(timezone.utc)
        matches: List[IntelIndicator] = []
        seen_ids: Set[str] = set()
        with self._connect() as conn:
            for itype, nval in lookup_keys:
                rows = conn.execute(
                    """
                    SELECT record_json FROM intel_indicators
                    WHERE indicator_type = ? AND normalized_value = ? AND revoked = 0
                    """,
                    (itype, nval),
                ).fetchall()
                for r in rows:
                    ind = IntelIndicator.model_validate_json(r["record_json"])
                    if ind.expires_at > now and ind.indicator_id not in seen_ids:
                        seen_ids.add(ind.indicator_id)
                        matches.append(ind)
        return matches

    def get_node_sequence(self, node_id: str) -> int:
        if not self._initialized and not self.db_path.exists():
            return 0
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_sequence FROM node_sync_state WHERE node_id = ?",
                (node_id,),
            ).fetchone()
        return int(row["last_sequence"]) if row else 0

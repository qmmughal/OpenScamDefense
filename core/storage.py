"""Opt-in local SQLite persistence for OpenScamDefense analysis history."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, List, Optional

from openscamdefense.core.crypto_storage import StorageEncryptor
from openscamdefense.core.models import AnalysisResult, HistorySummaryItem
from openscamdefense.core.security import redact_sensitive_text


def default_db_path() -> Path:
    """Resolve local SQLite path from OSD_DB_PATH or ~/.openscamdefense/history.db."""
    env_path = os.environ.get("OSD_DB_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".openscamdefense" / "history.db"


class SQLiteAnalysisStore:
    """Privacy-preserving local SQLite repository with lazy file init and explicit deletion."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        encryption_key: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path else default_db_path()
        resolved_key = (
            encryption_key
            if encryption_key is not None
            else os.environ.get("OSD_STORAGE_ENCRYPTION_KEY")
        )
        self.encryptor = StorageEncryptor(resolved_key)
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
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        analysis_id TEXT PRIMARY KEY,
                        input_type TEXT NOT NULL,
                        risk_category TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        input_preview TEXT NOT NULL,
                        analyzed_at TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        owner_id TEXT NOT NULL DEFAULT 'local',
                        tenant_id TEXT NOT NULL DEFAULT 'default'
                    )
                    """
                )
                existing_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(analysis_history)").fetchall()
                }
                if "owner_id" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE analysis_history ADD COLUMN owner_id TEXT NOT NULL DEFAULT 'local'"
                    )
                if "tenant_id" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE analysis_history ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'"
                    )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_analyzed_at ON analysis_history (analyzed_at DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_tenant_owner ON analysis_history (tenant_id, owner_id)"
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

    def save(
        self,
        result: AnalysisResult,
        raw_input: str,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> None:
        """Persist an AnalysisResult with optional AEAD encryption and tenant/owner scoping."""
        preview = self.encryptor.encrypt(redact_sensitive_text(raw_input, max_length=140))
        payload = self.encryptor.encrypt(result.model_dump_json())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO analysis_history
                (analysis_id, input_type, risk_category, risk_score, input_preview, analyzed_at, result_json, owner_id, tenant_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.analysis_id,
                    result.input_type.value,
                    result.risk_category.value,
                    result.risk_score,
                    preview,
                    result.analyzed_at.isoformat(),
                    payload,
                    owner_id,
                    tenant_id,
                ),
            )

    def list_recent(
        self,
        limit: int = 50,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> List[HistorySummaryItem]:
        """List recent opt-in saved analyses scoped to tenant (and owner unless admin), newest first."""
        if not self._initialized and not self.db_path.exists():
            return []
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                rows = conn.execute(
                    """
                    SELECT input_preview, result_json
                    FROM analysis_history
                    WHERE tenant_id = ?
                    ORDER BY analyzed_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT input_preview, result_json
                    FROM analysis_history
                    WHERE tenant_id = ? AND owner_id = ?
                    ORDER BY analyzed_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, owner_id, safe_limit),
                ).fetchall()

        summaries: List[HistorySummaryItem] = []
        for row in rows:
            raw_json = self.encryptor.decrypt(row["result_json"])
            raw_preview = self.encryptor.decrypt(row["input_preview"])
            parsed = AnalysisResult.model_validate_json(raw_json)
            summaries.append(
                HistorySummaryItem(
                    analysis_id=parsed.analysis_id,
                    input_type=parsed.input_type,
                    risk_category=parsed.risk_category,
                    risk_score=parsed.risk_score,
                    scam_categories=parsed.scam_categories,
                    input_preview=raw_preview,
                    analyzed_at=parsed.analyzed_at,
                )
            )
        return summaries

    def get(
        self,
        analysis_id: str,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> Optional[AnalysisResult]:
        """Retrieve a full saved AnalysisResult scoped by tenant and owner."""
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                row = conn.execute(
                    "SELECT result_json FROM analysis_history WHERE analysis_id = ? AND tenant_id = ?",
                    (analysis_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT result_json FROM analysis_history WHERE analysis_id = ? AND tenant_id = ? AND owner_id = ?",
                    (analysis_id, tenant_id, owner_id),
                ).fetchone()
        if not row:
            return None
        return AnalysisResult.model_validate_json(self.encryptor.decrypt(row["result_json"]))

    def delete(
        self,
        analysis_id: str,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> bool:
        """Delete a single saved analysis record scoped by tenant and owner."""
        if not self._initialized and not self.db_path.exists():
            return False
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                cur = conn.execute(
                    "DELETE FROM analysis_history WHERE analysis_id = ? AND tenant_id = ?",
                    (analysis_id, tenant_id),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM analysis_history WHERE analysis_id = ? AND tenant_id = ? AND owner_id = ?",
                    (analysis_id, tenant_id, owner_id),
                )
            return cur.rowcount > 0

    def clear_all(
        self,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> int:
        """Delete saved history records scoped by tenant and owner. Returns deleted count."""
        if not self._initialized and not self.db_path.exists():
            return 0
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                cur = conn.execute(
                    "DELETE FROM analysis_history WHERE tenant_id = ?",
                    (tenant_id,),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM analysis_history WHERE tenant_id = ? AND owner_id = ?",
                    (tenant_id, owner_id),
                )
            return cur.rowcount

    def purge_expired(self, retention_days: int) -> int:
        """Purge records older than retention_days across all tenants."""
        if retention_days < 0 or (not self._initialized and not self.db_path.exists()):
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM analysis_history WHERE analyzed_at < ?",
                (cutoff,),
            )
            return cur.rowcount

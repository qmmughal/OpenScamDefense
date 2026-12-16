"""Opt-in local SQLite persistence for OpenScamDefense analysis history."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List, Optional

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

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_db_path()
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
                        result_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_analyzed_at ON analysis_history (analyzed_at DESC)"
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

    def save(self, result: AnalysisResult, raw_input: str) -> None:
        """Persist an AnalysisResult with a PII-redacted input preview."""
        preview = redact_sensitive_text(raw_input, max_length=140)
        payload = result.model_dump_json()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO analysis_history
                (analysis_id, input_type, risk_category, risk_score, input_preview, analyzed_at, result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.analysis_id,
                    result.input_type.value,
                    result.risk_category.value,
                    result.risk_score,
                    preview,
                    result.analyzed_at.isoformat(),
                    payload,
                ),
            )

    def list_recent(self, limit: int = 50) -> List[HistorySummaryItem]:
        """List recent opt-in saved analyses, newest first."""
        if not self._initialized and not self.db_path.exists():
            return []
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT input_preview, result_json
                FROM analysis_history
                ORDER BY analyzed_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        summaries: List[HistorySummaryItem] = []
        for row in rows:
            parsed = AnalysisResult.model_validate_json(row["result_json"])
            summaries.append(
                HistorySummaryItem(
                    analysis_id=parsed.analysis_id,
                    input_type=parsed.input_type,
                    risk_category=parsed.risk_category,
                    risk_score=parsed.risk_score,
                    scam_categories=parsed.scam_categories,
                    input_preview=row["input_preview"],
                    analyzed_at=parsed.analyzed_at,
                )
            )
        return summaries

    def get(self, analysis_id: str) -> Optional[AnalysisResult]:
        """Retrieve a full saved AnalysisResult by analysis_id."""
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json FROM analysis_history WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        if not row:
            return None
        return AnalysisResult.model_validate_json(row["result_json"])

    def delete(self, analysis_id: str) -> bool:
        """Delete a single saved analysis record. Returns True if a row was removed."""
        if not self._initialized and not self.db_path.exists():
            return False
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM analysis_history WHERE analysis_id = ?",
                (analysis_id,),
            )
            return cur.rowcount > 0

    def clear_all(self) -> int:
        """Delete all saved local history records. Returns number of deleted entries."""
        if not self._initialized and not self.db_path.exists():
            return 0
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analysis_history")
            return cur.rowcount

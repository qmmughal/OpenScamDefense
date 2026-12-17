"""Encrypted, tenant-scoped SQLite conversation timeline storage with permanent deletion."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List, Optional

from pydantic import BaseModel

from openscamdefense.core.crypto_storage import StorageEncryptor
from openscamdefense.detectors.conversation.analyzer import ConversationAnalysisResult


def default_conversation_db_path() -> Path:
    env_path = os.environ.get("OSD_CONVERSATION_DB_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return Path.home() / ".openscamdefense" / "conversations.db"


class ConversationSummaryItem(BaseModel):
    conversation_id: str
    analyzed_at: str
    detected_channel: str
    message_count: int
    risk_category: str
    risk_score: float


class SQLiteConversationStore:
    """Stores opt-in conversation timelines encrypted at rest with permanent deletion."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        encryption_key: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path else default_conversation_db_path()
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
                    CREATE TABLE IF NOT EXISTS conversation_timelines (
                        conversation_id TEXT PRIMARY KEY,
                        analyzed_at TEXT NOT NULL,
                        detected_channel TEXT NOT NULL,
                        message_count INTEGER NOT NULL,
                        risk_category TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        owner_id TEXT NOT NULL DEFAULT 'local',
                        tenant_id TEXT NOT NULL DEFAULT 'default',
                        payload_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_conv_tenant_owner ON conversation_timelines (tenant_id, owner_id)"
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
        result: ConversationAnalysisResult,
        owner_id: str = "local",
        tenant_id: str = "default",
    ) -> None:
        payload = self.encryptor.encrypt(result.model_dump_json())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO conversation_timelines
                (conversation_id, analyzed_at, detected_channel, message_count, risk_category, risk_score, owner_id, tenant_id, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.conversation_id,
                    result.analyzed_at.isoformat(),
                    result.detected_channel,
                    result.message_count,
                    result.risk_category.value,
                    result.risk_score,
                    owner_id,
                    tenant_id,
                    payload,
                ),
            )

    def list_recent(
        self,
        limit: int = 50,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> List[ConversationSummaryItem]:
        if not self._initialized and not self.db_path.exists():
            return []
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                rows = conn.execute(
                    """
                    SELECT conversation_id, analyzed_at, detected_channel, message_count, risk_category, risk_score
                    FROM conversation_timelines
                    WHERE tenant_id = ?
                    ORDER BY analyzed_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT conversation_id, analyzed_at, detected_channel, message_count, risk_category, risk_score
                    FROM conversation_timelines
                    WHERE tenant_id = ? AND owner_id = ?
                    ORDER BY analyzed_at DESC
                    LIMIT ?
                    """,
                    (tenant_id, owner_id, safe_limit),
                ).fetchall()
        return [
            ConversationSummaryItem(
                conversation_id=r["conversation_id"],
                analyzed_at=r["analyzed_at"],
                detected_channel=r["detected_channel"],
                message_count=int(r["message_count"]),
                risk_category=r["risk_category"],
                risk_score=float(r["risk_score"]),
            )
            for r in rows
        ]

    def get(
        self,
        conversation_id: str,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> Optional[ConversationAnalysisResult]:
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                row = conn.execute(
                    "SELECT payload_json FROM conversation_timelines WHERE conversation_id = ? AND tenant_id = ?",
                    (conversation_id, tenant_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT payload_json FROM conversation_timelines WHERE conversation_id = ? AND tenant_id = ? AND owner_id = ?",
                    (conversation_id, tenant_id, owner_id),
                ).fetchone()
        if not row:
            return None
        return ConversationAnalysisResult.model_validate_json(self.encryptor.decrypt(row["payload_json"]))

    def delete(
        self,
        conversation_id: str,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> bool:
        if not self._initialized and not self.db_path.exists():
            return False
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                cur = conn.execute(
                    "DELETE FROM conversation_timelines WHERE conversation_id = ? AND tenant_id = ?",
                    (conversation_id, tenant_id),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM conversation_timelines WHERE conversation_id = ? AND tenant_id = ? AND owner_id = ?",
                    (conversation_id, tenant_id, owner_id),
                )
            return cur.rowcount > 0

    def clear_all(
        self,
        owner_id: str = "local",
        tenant_id: str = "default",
        allow_all_owners_in_tenant: bool = False,
    ) -> int:
        if not self._initialized and not self.db_path.exists():
            return 0
        with self._connect() as conn:
            if allow_all_owners_in_tenant:
                cur = conn.execute("DELETE FROM conversation_timelines WHERE tenant_id = ?", (tenant_id,))
            else:
                cur = conn.execute(
                    "DELETE FROM conversation_timelines WHERE tenant_id = ? AND owner_id = ?",
                    (tenant_id, owner_id),
                )
            return cur.rowcount

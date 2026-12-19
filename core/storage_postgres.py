"""Optional PostgreSQL persistence adapter for multi-user/enterprise deployments."""

from __future__ import annotations

import importlib.util
from typing import Callable, List, Optional

from openscamdefense.core.models import AnalysisResult, HistorySummaryItem
from openscamdefense.core.security import redact_sensitive_text


class PostgresAnalysisStore:
    """Repository matching SQLiteAnalysisStore over PostgreSQL (requires `psycopg`)."""

    def __init__(
        self,
        dsn: str,
        connection_factory: Optional[Callable[[], object]] = None,
    ) -> None:
        self.dsn = dsn
        self._connection_factory = connection_factory
        self._initialized = False

    def _get_connection(self):
        if self._connection_factory is not None:
            return self._connection_factory()
        if importlib.util.find_spec("psycopg") is None:
            raise RuntimeError(
                "Optional dependency 'psycopg' is not installed. "
                "Install psycopg[binary] for PostgreSQL multi-user persistence."
            )
        import psycopg  # type: ignore[import-not-found]

        return psycopg.connect(self.dsn)

    def ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analysis_history (
                        analysis_id TEXT PRIMARY KEY,
                        input_type TEXT NOT NULL,
                        risk_category TEXT NOT NULL,
                        risk_score DOUBLE PRECISION NOT NULL,
                        input_preview TEXT NOT NULL,
                        analyzed_at TIMESTAMPTZ NOT NULL,
                        result_json TEXT NOT NULL
                    )
                    """
                )
            conn.commit()
        self._initialized = True

    def save(self, result: AnalysisResult, raw_input: str) -> None:
        self.ensure_schema()
        preview = redact_sensitive_text(raw_input, max_length=140)
        payload = result.model_dump_json()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO analysis_history
                    (analysis_id, input_type, risk_category, risk_score, input_preview, analyzed_at, result_json)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (analysis_id) DO UPDATE SET
                        result_json = EXCLUDED.result_json,
                        risk_score = EXCLUDED.risk_score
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
            conn.commit()

    def list_recent(self, limit: int = 50) -> List[HistorySummaryItem]:
        self.ensure_schema()
        safe_limit = max(1, min(limit, 500))
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT input_preview, result_json
                    FROM analysis_history
                    ORDER BY analyzed_at DESC
                    LIMIT %s
                    """,
                    (safe_limit,),
                )
                rows = cur.fetchall()
        out: List[HistorySummaryItem] = []
        for preview, result_json in rows:
            parsed = AnalysisResult.model_validate_json(result_json)
            out.append(
                HistorySummaryItem(
                    analysis_id=parsed.analysis_id,
                    input_type=parsed.input_type,
                    risk_category=parsed.risk_category,
                    risk_score=parsed.risk_score,
                    scam_categories=parsed.scam_categories,
                    input_preview=preview,
                    analyzed_at=parsed.analyzed_at,
                )
            )
        return out

    def get(self, analysis_id: str) -> Optional[AnalysisResult]:
        self.ensure_schema()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT result_json FROM analysis_history WHERE analysis_id = %s",
                    (analysis_id,),
                )
                row = cur.fetchone()
        return AnalysisResult.model_validate_json(row[0]) if row else None

    def delete(self, analysis_id: str) -> bool:
        self.ensure_schema()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM analysis_history WHERE analysis_id = %s",
                    (analysis_id,),
                )
                deleted = cur.rowcount > 0
            conn.commit()
        return deleted

    def clear_all(self) -> int:
        self.ensure_schema()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM analysis_history")
                count = cur.rowcount
            conn.commit()
        return count


class MultiTenantPostgresStore:
    """Multi-tenant PostgreSQL repository enforcing owner_id and tenant_id isolation."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._initialized = False

    def _get_connection(self):
        if importlib.util.find_spec("psycopg") is None:
            raise RuntimeError(
                "Optional dependency 'psycopg' is not installed. "
                "Install psycopg[binary] for PostgreSQL multi-user persistence."
            )
        import psycopg  # type: ignore[import-not-found]

        return psycopg.connect(self.dsn)

    def ensure_schema(self) -> None:
        if self._initialized:
            return
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tenant_analysis_history (
                        analysis_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        owner_id TEXT NOT NULL,
                        input_type TEXT NOT NULL,
                        risk_category TEXT NOT NULL,
                        risk_score DOUBLE PRECISION NOT NULL,
                        input_preview TEXT NOT NULL,
                        analyzed_at TIMESTAMPTZ NOT NULL,
                        result_json TEXT NOT NULL
                    )
                    """
                )
            conn.commit()
        self._initialized = True

    def save(
        self,
        result: AnalysisResult,
        raw_input: str,
        *,
        tenant_id: str = "default",
        owner_id: str = "local",
    ) -> None:
        self.ensure_schema()
        preview = redact_sensitive_text(raw_input, max_length=140)
        payload = result.model_dump_json()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tenant_analysis_history
                    (analysis_id, tenant_id, owner_id, input_type, risk_category, risk_score, input_preview, analyzed_at, result_json)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (analysis_id) DO UPDATE SET
                        result_json = EXCLUDED.result_json,
                        risk_score = EXCLUDED.risk_score
                    """,
                    (
                        result.analysis_id,
                        tenant_id,
                        owner_id,
                        result.input_type.value,
                        result.risk_category.value,
                        result.risk_score,
                        preview,
                        result.analyzed_at.isoformat(),
                        payload,
                    ),
                )
            conn.commit()

    def list_recent(
        self,
        *,
        tenant_id: str = "default",
        owner_id: str = "local",
        allow_all_owners_in_tenant: bool = False,
        limit: int = 50,
    ) -> List[HistorySummaryItem]:
        self.ensure_schema()
        safe_limit = max(1, min(limit, 500))
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                if allow_all_owners_in_tenant:
                    cur.execute(
                        """
                        SELECT input_preview, result_json
                        FROM tenant_analysis_history
                        WHERE tenant_id = %s
                        ORDER BY analyzed_at DESC
                        LIMIT %s
                        """,
                        (tenant_id, safe_limit),
                    )
                else:
                    cur.execute(
                        """
                        SELECT input_preview, result_json
                        FROM tenant_analysis_history
                        WHERE tenant_id = %s AND owner_id = %s
                        ORDER BY analyzed_at DESC
                        LIMIT %s
                        """,
                        (tenant_id, owner_id, safe_limit),
                    )
                rows = cur.fetchall()
        out: List[HistorySummaryItem] = []
        for preview, result_json in rows:
            parsed = AnalysisResult.model_validate_json(result_json)
            out.append(
                HistorySummaryItem(
                    analysis_id=parsed.analysis_id,
                    input_type=parsed.input_type,
                    risk_category=parsed.risk_category,
                    risk_score=parsed.risk_score,
                    scam_categories=parsed.scam_categories,
                    input_preview=preview,
                    analyzed_at=parsed.analyzed_at,
                )
            )
        return out

    def get(
        self,
        analysis_id: str,
        *,
        tenant_id: str = "default",
        owner_id: str = "local",
        allow_all_owners_in_tenant: bool = False,
    ) -> Optional[AnalysisResult]:
        self.ensure_schema()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                if allow_all_owners_in_tenant:
                    cur.execute(
                        "SELECT result_json FROM tenant_analysis_history WHERE analysis_id = %s AND tenant_id = %s",
                        (analysis_id, tenant_id),
                    )
                else:
                    cur.execute(
                        "SELECT result_json FROM tenant_analysis_history WHERE analysis_id = %s AND tenant_id = %s AND owner_id = %s",
                        (analysis_id, tenant_id, owner_id),
                    )
                row = cur.fetchone()
        return AnalysisResult.model_validate_json(row[0]) if row else None

    def delete(
        self,
        analysis_id: str,
        *,
        tenant_id: str = "default",
        owner_id: str = "local",
        allow_all_owners_in_tenant: bool = False,
    ) -> bool:
        self.ensure_schema()
        with self._get_connection() as conn:
            with conn.cursor() as cur:
                if allow_all_owners_in_tenant:
                    cur.execute(
                        "DELETE FROM tenant_analysis_history WHERE analysis_id = %s AND tenant_id = %s",
                        (analysis_id, tenant_id),
                    )
                else:
                    cur.execute(
                        "DELETE FROM tenant_analysis_history WHERE analysis_id = %s AND tenant_id = %s AND owner_id = %s",
                        (analysis_id, tenant_id, owner_id),
                    )
                deleted = cur.rowcount > 0
            conn.commit()
        return deleted

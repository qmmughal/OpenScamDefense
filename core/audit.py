"""Zero-PII structured security audit logger for OpenScamDefense."""

from __future__ import annotations

import hashlib
import os
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque, Dict, List, Optional

from pydantic import BaseModel, Field

from openscamdefense.core.security import redact_sensitive_text


class SecurityAuditEvent(BaseModel):
    """Structured security event omitting raw message bodies, URLs, and credentials."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: str
    outcome: str
    actor_id: str = "anonymous"
    tenant_id: str = "default"
    client_ip_hash: str = "unknown"
    details: Dict[str, str] = Field(default_factory=dict)


def hash_client_ip(client_ip: str) -> str:
    cleaned = (client_ip or "unknown").strip()
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]


class SecurityAuditLogger:
    """Bounded in-memory + optional JSONL security audit trail."""

    def __init__(
        self,
        log_path: Optional[Path] = None,
        max_memory_events: int = 500,
    ) -> None:
        env_path = os.environ.get("OSD_AUDIT_LOG_PATH", "").strip()
        self.log_path: Optional[Path] = log_path or (Path(env_path) if env_path else None)
        self._events: Deque[SecurityAuditEvent] = deque(maxlen=max_memory_events)

    def record(
        self,
        event_type: str,
        outcome: str,
        actor_id: str = "anonymous",
        tenant_id: str = "default",
        client_ip: str = "unknown",
        details: Optional[Dict[str, object]] = None,
    ) -> SecurityAuditEvent:
        safe_details: Dict[str, str] = {}
        for k, v in (details or {}).items():
            safe_details[str(k)[:48]] = redact_sensitive_text(str(v), max_length=120)

        event = SecurityAuditEvent(
            event_type=event_type,
            outcome=outcome,
            actor_id=redact_sensitive_text(actor_id, max_length=64),
            tenant_id=redact_sensitive_text(tenant_id, max_length=64),
            client_ip_hash=hash_client_ip(client_ip),
            details=safe_details,
        )
        self._events.append(event)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")
        return event

    def recent_events(self, limit: int = 50) -> List[SecurityAuditEvent]:
        items = list(self._events)
        return items[-max(1, limit) :]

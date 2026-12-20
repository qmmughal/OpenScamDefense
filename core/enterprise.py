"""Enterprise fraud protection: multi-tenant orgs, supplier invoice verification, review queues & HMAC webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import urlparse
from uuid import uuid4

from pydantic import BaseModel, Field

from openscamdefense.core.security import classify_ip_host, validate_regex_safety


def _hash_bank_identifier(raw_account: str) -> str:
    """Hash IBAN/account/routing strings with SHA-256 so raw financial numbers are never persisted."""
    normalized = re.sub(r"[\s\-]+", "", (raw_account or "").strip().upper())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class OrganizationRecord(BaseModel):
    org_id: str = Field(default_factory=lambda: f"org_{uuid4().hex[:10]}")
    name: str = Field(..., min_length=2, max_length=120)
    tenant_id: str = Field(..., min_length=2, max_length=80)
    block_threshold: float = Field(default=65.0, ge=0.0, le=100.0)
    require_dual_approval_over: float = Field(default=5000.0, ge=0.0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SupplierProfile(BaseModel):
    supplier_id: str = Field(default_factory=lambda: f"sup_{uuid4().hex[:10]}")
    org_id: str
    supplier_name: str
    verified_domain: str
    bank_account_hash: str
    currency: str = "USD"
    typical_max_amount: float = Field(default=25_000.0, ge=0.0)
    verified_callback_phone: Optional[str] = None


class InvoiceVerificationResult(BaseModel):
    invoice_check_id: str = Field(default_factory=lambda: f"inv_{uuid4().hex[:12]}")
    org_id: str
    supplier_id: str
    bank_details_changed: bool
    sender_domain_mismatch: bool
    unusual_amount: bool
    suspicious_redirection_cues: bool
    auto_approved: bool = False  # Hard invariant: never auto-approve financial transactions
    requires_independent_verification: bool
    risk_level: str
    findings: List[str]
    recommended_actions: List[str]


class ReviewQueueItem(BaseModel):
    review_id: str = Field(default_factory=lambda: f"rev_{uuid4().hex[:12]}")
    org_id: str
    item_type: str
    summary: str
    risk_category: str
    status: str = "pending"  # pending, approved, blocked
    reviewer_id: Optional[str] = None
    resolution_notes: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


_INVOICE_URGENT_CHANGE_RE = re.compile(
    r"\b(?:updated\s+(?:bank|wire|iban|payment)\s+(?:details|instructions)|"
    r"new\s+(?:bank|beneficiary|vendor)\s+account|do\s+not\s+call|skip\s+verification|"
    r"remit\s+immediately)\b",
    re.IGNORECASE,
)


def build_signed_webhook_event(
    *,
    webhook_url: str,
    event_type: str,
    event_data: Dict[str, Any],
    signing_secret: str,
) -> Dict[str, Any]:
    """Validate webhook SSRF posture and sign an alert payload without private victim text."""
    parsed = urlparse((webhook_url or "").strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Enterprise webhooks must use an explicit HTTPS URL.")
    ip_info = classify_ip_host(parsed.hostname)
    if ip_info.get("is_private_or_reserved") or ip_info.get("is_link_local_metadata"):
        raise ValueError("SSRF policy violation: webhook cannot target private, loopback, or metadata hosts.")
    if parsed.hostname.lower() in {"localhost", "metadata.google.internal"}:
        raise ValueError("SSRF policy violation: webhook host rejected.")

    safe_envelope = {
        "event_type": event_type,
        "emitted_at": datetime.now(timezone.utc).isoformat(),
        "data": event_data,
    }
    body_bytes = json.dumps(safe_envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return {
        "webhook_url": webhook_url,
        "headers": {
            "Content-Type": "application/json",
            "X-OSD-Signature-SHA256": f"sha256={sig}",
        },
        "payload": safe_envelope,
    }


class EnterpriseStore:
    """Multi-tenant SQLite store for organizations, suppliers, custom rules, and review queues."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = (
            Path(db_path)
            if db_path
            else Path.home() / ".openscamdefense" / "enterprise.db"
        )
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
                    CREATE TABLE IF NOT EXISTS enterprise_orgs (
                        org_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        record_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS enterprise_suppliers (
                        supplier_id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        record_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS enterprise_custom_rules (
                        rule_id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        pattern TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        title TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS enterprise_reviews (
                        review_id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        record_json TEXT NOT NULL
                    )
                    """
                )
                self._initialized = True
            with conn:
                yield conn
        finally:
            conn.close()

    def create_org(self, name: str, tenant_id: str, block_threshold: float = 65.0) -> OrganizationRecord:
        org = OrganizationRecord(name=name, tenant_id=tenant_id, block_threshold=block_threshold)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO enterprise_orgs (org_id, tenant_id, record_json) VALUES (?, ?, ?)",
                (org.org_id, org.tenant_id, org.model_dump_json()),
            )
        return org

    def get_org(self, org_id: str) -> Optional[OrganizationRecord]:
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM enterprise_orgs WHERE org_id = ?",
                (org_id,),
            ).fetchone()
        return OrganizationRecord.model_validate_json(row["record_json"]) if row else None

    def list_orgs(self, tenant_id: Optional[str] = None) -> List[OrganizationRecord]:
        if not self._initialized and not self.db_path.exists():
            return []
        with self._connect() as conn:
            if tenant_id is not None:
                rows = conn.execute(
                    "SELECT record_json FROM enterprise_orgs WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT record_json FROM enterprise_orgs").fetchall()
        return [OrganizationRecord.model_validate_json(r["record_json"]) for r in rows]

    def ensure_org_access(
        self,
        org_id: str,
        tenant_id: str,
        *,
        require_registered: bool = False,
    ) -> Optional[OrganizationRecord]:
        """Verify org ownership for tenant_id; raise PermissionError on mismatch or unregistered enforced org."""
        org = self.get_org(org_id)
        if org is not None:
            if org.tenant_id != tenant_id:
                raise PermissionError(f"Access denied for organization '{org_id}'.")
            return org
        if require_registered:
            raise PermissionError(f"Access denied for organization '{org_id}'.")
        return None

    def list_suppliers(self, org_id: str) -> List[SupplierProfile]:
        if not self._initialized and not self.db_path.exists():
            return []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT record_json FROM enterprise_suppliers WHERE org_id = ?",
                (org_id,),
            ).fetchall()
        return [SupplierProfile.model_validate_json(r["record_json"]) for r in rows]

    def register_supplier(
        self,
        *,
        org_id: str,
        supplier_name: str,
        verified_domain: str,
        bank_account_or_iban: str,
        currency: str = "USD",
        typical_max_amount: float = 25_000.0,
        verified_callback_phone: Optional[str] = None,
    ) -> SupplierProfile:
        profile = SupplierProfile(
            org_id=org_id,
            supplier_name=supplier_name,
            verified_domain=verified_domain.strip().lower(),
            bank_account_hash=_hash_bank_identifier(bank_account_or_iban),
            currency=currency.strip().upper(),
            typical_max_amount=typical_max_amount,
            verified_callback_phone=verified_callback_phone,
        )
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO enterprise_suppliers (supplier_id, org_id, record_json) VALUES (?, ?, ?)",
                (profile.supplier_id, profile.org_id, profile.model_dump_json()),
            )
        return profile

    def get_supplier(self, org_id: str, supplier_id: str) -> Optional[SupplierProfile]:
        if not self._initialized and not self.db_path.exists():
            return None
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM enterprise_suppliers WHERE org_id = ? AND supplier_id = ?",
                (org_id, supplier_id),
            ).fetchone()
        return SupplierProfile.model_validate_json(row["record_json"]) if row else None

    def add_org_rule(self, org_id: str, rule_id: str, pattern: str, severity: str, title: str) -> None:
        validate_regex_safety(pattern)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO enterprise_custom_rules (rule_id, org_id, pattern, severity, title)
                VALUES (?, ?, ?, ?, ?)
                """,
                (rule_id, org_id, pattern, severity, title),
            )

    def enqueue_review(
        self, org_id: str, item_type: str, summary: str, risk_category: str
    ) -> ReviewQueueItem:
        item = ReviewQueueItem(
            org_id=org_id,
            item_type=item_type,
            summary=summary[:300],
            risk_category=risk_category,
        )
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO enterprise_reviews (review_id, org_id, status, record_json) VALUES (?, ?, ?, ?)",
                (item.review_id, item.org_id, item.status, item.model_dump_json()),
            )
        return item

    def list_reviews(self, org_id: str, status: Optional[str] = None) -> List[ReviewQueueItem]:
        if not self._initialized and not self.db_path.exists():
            return []
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT record_json FROM enterprise_reviews WHERE org_id = ? AND status = ?",
                    (org_id, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT record_json FROM enterprise_reviews WHERE org_id = ?",
                    (org_id,),
                ).fetchall()
        return [ReviewQueueItem.model_validate_json(r["record_json"]) for r in rows]

    def resolve_review(
        self, org_id: str, review_id: str, reviewer_id: str, decision: str, notes: str = ""
    ) -> ReviewQueueItem:
        if decision not in {"approved", "blocked"}:
            raise ValueError("Review decision must be 'approved' or 'blocked'.")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM enterprise_reviews WHERE org_id = ? AND review_id = ?",
                (org_id, review_id),
            ).fetchone()
            if not row:
                raise ValueError(f"Review item '{review_id}' not found for org '{org_id}'.")
            item = ReviewQueueItem.model_validate_json(row["record_json"])
            updated = item.model_copy(
                update={
                    "status": decision,
                    "reviewer_id": reviewer_id,
                    "resolution_notes": notes[:300],
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            conn.execute(
                "UPDATE enterprise_reviews SET status = ?, record_json = ? WHERE org_id = ? AND review_id = ?",
                (updated.status, updated.model_dump_json(), org_id, review_id),
            )
            return updated


class SupplierInvoiceVerifier:
    """Detects supplier IBAN switches, sender impersonation, and unusual payment instructions."""

    def __init__(self, store: EnterpriseStore) -> None:
        self.store = store

    def verify_invoice_payment(
        self,
        *,
        org_id: str,
        supplier_id: str,
        bank_account_or_iban: str,
        amount: float,
        currency: str,
        sender_domain: str,
        invoice_text: str = "",
    ) -> InvoiceVerificationResult:
        supplier = self.store.get_supplier(org_id=org_id, supplier_id=supplier_id)
        if supplier is None:
            raise ValueError(f"Supplier '{supplier_id}' not registered for org '{org_id}'.")

        incoming_hash = _hash_bank_identifier(bank_account_or_iban)
        bank_changed = incoming_hash != supplier.bank_account_hash
        clean_domain = sender_domain.strip().lower()
        domain_mismatch = bool(
            clean_domain
            and clean_domain != supplier.verified_domain
            and not clean_domain.endswith(f".{supplier.verified_domain}")
        )
        unusual_amount = amount > supplier.typical_max_amount or currency.strip().upper() != supplier.currency
        redirection_cues = bool(invoice_text and _INVOICE_URGENT_CHANGE_RE.search(invoice_text))

        findings: List[str] = []
        if bank_changed:
            findings.append("Incoming invoice bank account/IBAN differs from verified supplier record on file.")
        if domain_mismatch:
            findings.append(
                f"Sender domain '{clean_domain}' does not match verified supplier domain '{supplier.verified_domain}'."
            )
        if unusual_amount:
            findings.append(
                f"Invoice amount/currency ({amount} {currency}) exceeds or differs from baseline ({supplier.typical_max_amount} {supplier.currency})."
            )
        if redirection_cues:
            findings.append("Invoice text contains urgent payment-redirection phrasing.")

        requires_verification = bank_changed or domain_mismatch or unusual_amount or redirection_cues
        if bank_changed or (domain_mismatch and redirection_cues):
            risk_level = "critical"
        elif domain_mismatch or redirection_cues or unusual_amount:
            risk_level = "high"
        else:
            risk_level = "low"

        actions = [
            f"Verify payment details out-of-band using pre-established supplier callback ({supplier.verified_callback_phone or 'trusted directory'}).",
            "OpenScamDefense never auto-approves or initiates financial transfers.",
        ]
        if requires_verification:
            self.store.enqueue_review(
                org_id=org_id,
                item_type="supplier_invoice",
                summary=f"Supplier '{supplier.supplier_name}' verification required ({risk_level})",
                risk_category=risk_level,
            )

        return InvoiceVerificationResult(
            org_id=org_id,
            supplier_id=supplier_id,
            bank_details_changed=bank_changed,
            sender_domain_mismatch=domain_mismatch,
            unusual_amount=unusual_amount,
            suspicious_redirection_cues=redirection_cues,
            auto_approved=False,
            requires_independent_verification=requires_verification,
            risk_level=risk_level,
            findings=findings or ["Matches supplier baseline metadata; manual finance release still required."],
            recommended_actions=actions,
        )

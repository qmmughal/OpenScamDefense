"""Security hardening tests for auth, RBAC, tenant isolation, encrypted SQLite, streaming limits, and audit logs."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.audit import SecurityAuditLogger
from openscamdefense.core.auth import APIKeyEntry, AuthConfig, Role
from openscamdefense.core.crypto_storage import StorageCryptoError
from openscamdefense.core.models import ScamCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.security import (
    InputValidationError,
    safe_resolve_under_root,
    validate_analysis_id,
    validate_regex_safety,
)
from openscamdefense.core.storage import SQLiteAnalysisStore


def _make_hs256_jwt(payload: dict, secret: str) -> str:
    def _b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    h_b64 = _b64({"alg": "HS256", "typ": "JWT"})
    p_b64 = _b64(payload)
    sig = hmac.new(secret.encode("utf-8"), f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{h_b64}.{p_b64}.{s_b64}"


def _make_eddsa_jwt(payload: dict, priv: Ed25519PrivateKey) -> str:
    def _b64(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    h_b64 = _b64({"alg": "EdDSA", "typ": "JWT"})
    p_b64 = _b64(payload)
    sig = priv.sign(f"{h_b64}.{p_b64}".encode("ascii"))
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{h_b64}.{p_b64}.{s_b64}"


class TestSecurityHardening(unittest.TestCase):
    def test_auth_rbac_and_tenant_isolation(self) -> None:
        secret = "unit-test-jwt-secret-123456"
        priv = Ed25519PrivateKey.generate()
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        auth_cfg = AuthConfig(
            auth_required=True,
            api_keys={
                "key-alice": APIKeyEntry(subject="alice", tenant_id="org_a", role=Role.ANALYST),
                "key-bob": APIKeyEntry(subject="bob", tenant_id="org_a", role=Role.ANALYST),
                "key-viewer": APIKeyEntry(subject="viewer", tenant_id="org_a", role=Role.VIEWER),
                "key-admin-a": APIKeyEntry(subject="admin_a", tenant_id="org_a", role=Role.ADMIN),
            },
            jwt_secret=secret,
            oidc_public_key_pem=pub_pem,
            oidc_issuer="https://idp.example.org",
            oidc_audience="openscamdefense",
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "history.db"
            audit_logger = SecurityAuditLogger(log_path=Path(tmp) / "audit.jsonl")
            app = create_app(
                db_path=db_path,
                auth_config=auth_cfg,
                storage_encryption_key="super-secret-storage-key",
                audit_logger=audit_logger,
            )
            client = TestClient(app)

            # Missing credentials -> 401
            r_unauth = client.post("/api/v1/analyze/text", json={"text": "Hello bank alert"})
            self.assertEqual(r_unauth.status_code, 401)

            # Viewer cannot run analysis or delete history -> 403
            r_viewer = client.post(
                "/api/v1/analyze/text",
                headers={"X-OSD-API-Key": "key-viewer"},
                json={"text": "Buy Apple gift card now."},
            )
            self.assertEqual(r_viewer.status_code, 403)

            # Alice saves a scan
            r_alice = client.post(
                "/api/v1/analyze/text",
                headers={"X-OSD-API-Key": "key-alice"},
                json={"text": "URGENT: buy Apple gift cards for alice@example.com!", "save_to_history": True},
            )
            self.assertEqual(r_alice.status_code, 200)
            aid = r_alice.json()["analysis_id"]

            # Bob cannot see or delete Alice's history in org_a
            self.assertEqual(
                client.get("/api/v1/history", headers={"X-OSD-API-Key": "key-bob"}).json(), []
            )
            self.assertEqual(
                client.get(f"/api/v1/history/{aid}", headers={"X-OSD-API-Key": "key-bob"}).status_code,
                404,
            )
            self.assertEqual(
                client.delete(f"/api/v1/history/{aid}", headers={"X-OSD-API-Key": "key-bob"}).status_code,
                404,
            )

            # HS256 JWT user in org_b is isolated from org_a even with admin role
            jwt_org_b = _make_hs256_jwt(
                {
                    "sub": "admin_b",
                    "tenant_id": "org_b",
                    "role": "admin",
                    "iss": "https://idp.example.org",
                    "aud": "openscamdefense",
                    "exp": time.time() + 300,
                },
                secret,
            )
            self.assertEqual(
                client.get("/api/v1/history", headers={"Authorization": f"Bearer {jwt_org_b}"}).json(),
                [],
            )

            # EdDSA JWT in org_a with admin role sees org_a record
            ed_jwt = _make_eddsa_jwt(
                {
                    "sub": "oidc_admin",
                    "tenant_id": "org_a",
                    "role": "admin",
                    "iss": "https://idp.example.org",
                    "aud": "openscamdefense",
                    "exp": time.time() + 300,
                },
                priv,
            )
            r_list = client.get("/api/v1/history", headers={"Authorization": f"Bearer {ed_jwt}"})
            self.assertEqual(r_list.status_code, 200)
            self.assertEqual(len(r_list.json()), 1)

            # Malformed analysis_id blocked before hitting Content-Disposition
            self.assertEqual(
                client.get(
                    "/api/v1/history/not-a-valid-id/export",
                    headers={"X-OSD-API-Key": "key-alice"},
                ).status_code,
                422,
            )

            # Verify encryption at rest in SQLite & zero-PII audit log
            conn = sqlite3.connect(str(db_path))
            row = conn.execute("SELECT input_preview, result_json FROM analysis_history").fetchone()
            conn.close()
            self.assertTrue(row[0].startswith("enc:v1:"))
            self.assertTrue(row[1].startswith("enc:v1:"))
            self.assertNotIn("Apple gift cards", row[1])

            audit_raw = (Path(tmp) / "audit.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("alice@example.com", audit_raw)
            self.assertNotIn("key-alice", audit_raw)

    def test_encrypted_storage_wrong_key_and_retention_purge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "enc.db"
            store = SQLiteAnalysisStore(db_path=db_path, encryption_key="correct-passphrase")
            res = DetectionPipeline().analyze_text("Buy gift cards urgent.")
            store.save(res, "Buy gift cards urgent.")

            wrong_store = SQLiteAnalysisStore(db_path=db_path, encryption_key="wrong-passphrase")
            with self.assertRaises(StorageCryptoError):
                wrong_store.list_recent()

            # Backdate record by 40 days and test retention purge(30)
            old_ts = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE analysis_history SET analyzed_at = ?", (old_ts,))
            conn.commit()
            conn.close()

            self.assertEqual(store.purge_expired(retention_days=30), 1)
            self.assertEqual(len(store.list_recent()), 0)

    def test_streaming_size_limit_and_input_guards(self) -> None:
        app = create_app(rate_limit_per_min=50)
        client = TestClient(app)
        oversized = {"text": "A" * (270 * 1024)}
        resp = client.post("/api/v1/analyze/text", json=oversized)
        self.assertEqual(resp.status_code, 413)

        with self.assertRaises(InputValidationError):
            validate_analysis_id("osd_1234\r\nEvil: header")

        with self.assertRaises(InputValidationError):
            safe_resolve_under_root(Path("."), "../../etc/passwd")

        with self.assertRaises(InputValidationError):
            validate_regex_safety(r"^(a+)+$")

        validate_regex_safety(r"\bverify\s+account\b")


if __name__ == "__main__":
    unittest.main()

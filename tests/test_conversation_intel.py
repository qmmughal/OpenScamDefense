"""Tests for multi-turn conversation parsers, grooming/escalation analyzer, encrypted store, and API routes."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app
from openscamdefense.core.models import RiskCategory, ScamCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.conversation import (
    ConversationScamAnalyzer,
    SQLiteConversationStore,
    parse_conversation,
)


class TestConversationIntelligence(unittest.TestCase):
    def test_parsers_cover_whatsapp_telegram_and_email_threads(self) -> None:
        wa_raw = (
            "[12/05/2026, 10:00] Stranger: Sorry wrong number! You seem like such a kind soul.\n"
            "[12/05/2026, 10:15] Stranger: Let's move our chat to Telegram, my uncle teaches crypto liquidity mining.\n"
            "[12/05/2026, 10:30] Stranger: Don't tell your family, it is our secret. Pay the clearance fee in USDT today."
        )
        wa_msgs = parse_conversation(wa_raw)
        self.assertEqual(len(wa_msgs), 3)
        self.assertEqual(wa_msgs[0].channel, "whatsapp")

        tg_raw = json.dumps(
            {
                "name": "Chat",
                "messages": [
                    {"id": 1, "date": "2026-12-01T10:00:00", "from": "Recruiter", "text": "App optimization task job"},
                    {
                        "id": 2,
                        "date": "2026-12-01T10:05:00",
                        "from": "Recruiter",
                        "text": [{"type": "plain", "text": "Complete 30 tasks and deposit to unlock commission."}],
                    },
                ],
            }
        )
        tg_msgs = parse_conversation(tg_raw)
        self.assertEqual(len(tg_msgs), 2)
        self.assertEqual(tg_msgs[0].channel, "telegram")

        email_raw = (
            "Please remit immediately to our new bank account; old account is under audit.\n"
            "On Mon, Dec 14, 2026 Vendor wrote:\n"
            "Attached is the invoice from last month."
        )
        email_msgs = parse_conversation(email_raw)
        self.assertGreaterEqual(len(email_msgs), 2)
        self.assertEqual(email_msgs[0].channel, "email_thread")

    def test_detects_multi_stage_grooming_and_keeps_benign_low_risk(self) -> None:
        scam_wa = (
            "[12/05/2026, 09:00] Alex: Wrong number! You are such a kind soul.\n"
            "[12/05/2026, 09:10] Alex: My uncle runs an exclusive crypto platform, I made a small test profit.\n"
            "[12/05/2026, 09:20] Alex: Don't tell your family, keep this strictly secret.\n"
            "[12/05/2026, 09:30] Alex: Pay the clearance fee via Apple gift card now!"
        )
        analyzer = ConversationScamAnalyzer()
        res = analyzer.analyze_raw(scam_wa)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        self.assertGreaterEqual(len(res.escalation_stages), 3)
        self.assertEqual(len(res.evidence_timeline), 4)
        self.assertIn(ScamCategory.CRYPTO_FRAUD, res.scam_categories)
        self.assertTrue(any("intentions with certainty" in lim for lim in res.limitations))

        benign = (
            "[12/05/2026, 12:00] Maya: Hey, are we still meeting at the coffee shop at 3 PM?\n"
            "[12/05/2026, 12:01] Sam: Yes! I will bring the project slides."
        )
        benign_res = analyzer.analyze_raw(benign)
        self.assertEqual(benign_res.risk_category, RiskCategory.LOW)
        self.assertEqual(len(benign_res.detected_patterns), 0)

    def test_encrypted_conversation_store_and_api_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "history.db"
            app = create_app(db_path=db_path, storage_encryption_key="conv-test-key")
            client = TestClient(app)

            resp = client.post(
                "/api/v1/analyze/conversation",
                json={
                    "raw_content": (
                        "Caller: Move your savings into a safe account immediately.\n"
                        "Caller: Don't tell your bank teller why you are withdrawing."
                    ),
                    "save_to_history": True,
                },
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            cid = body["conversation_id"]
            self.assertIn(body["risk_category"], {"high", "critical"})

            # Check ciphertext in conversations.db
            conn = sqlite3.connect(str(Path(tmp) / "conversations.db"))
            raw_row = conn.execute("SELECT payload_json FROM conversation_timelines").fetchone()
            conn.close()
            self.assertTrue(raw_row[0].startswith("enc:v1:"))

            listed = client.get("/api/v1/conversations").json()
            self.assertEqual(len(listed), 1)
            self.assertEqual(client.get(f"/api/v1/conversations/{cid}").status_code, 200)
            self.assertEqual(client.delete(f"/api/v1/conversations/{cid}").status_code, 200)
            self.assertEqual(client.get("/api/v1/conversations").json(), [])


if __name__ == "__main__":
    unittest.main()

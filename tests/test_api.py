"""Integration tests for the FastAPI REST backend."""

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openscamdefense.api.app import create_app


class TestAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "api_history.db"
        self.app = create_app(db_path=self.db_path, rate_limit_per_min=50)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_health_and_security_headers(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ok")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")

    def test_analyze_text_and_url_endpoints(self) -> None:
        t_resp = self.client.post(
            "/api/v1/analyze/text",
            json={
                "text": "URGENT: Your bank account is suspended. Buy a Google Play card now.",
                "save_to_history": False,
            },
        )
        self.assertEqual(t_resp.status_code, 200)
        body = t_resp.json()
        self.assertIn(body["risk_category"], ["high", "critical"])
        self.assertTrue(len(body["indicators"]) >= 1)

        u_resp = self.client.post(
            "/api/v1/analyze/url",
            json={"url": "https://paypa1-security-verify.xyz/signin", "save_to_history": False},
        )
        self.assertEqual(u_resp.status_code, 200)
        self.assertIn(u_resp.json()["risk_category"], ["high", "critical"])

        # History remains empty when save_to_history=False
        h_resp = self.client.get("/api/v1/history")
        self.assertEqual(h_resp.status_code, 200)
        self.assertEqual(h_resp.json(), [])

    def test_opt_in_history_export_and_delete(self) -> None:
        resp = self.client.post(
            "/api/v1/analyze",
            json={
                "text": "Enter your 12-word seed phrase to recover wallet.",
                "url": "https://metamask-rectify.xyz/sync",
                "save_to_history": True,
            },
        )
        self.assertEqual(resp.status_code, 200)
        aid = resp.json()["analysis_id"]

        list_resp = self.client.get("/api/v1/history")
        self.assertEqual(len(list_resp.json()), 1)

        md_resp = self.client.get(f"/api/v1/history/{aid}/export?format=markdown")
        self.assertEqual(md_resp.status_code, 200)
        self.assertIn("OpenScamDefense Analysis Report", md_resp.text)

        del_resp = self.client.delete(f"/api/v1/history/{aid}")
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/history").json(), [])

    def test_rate_limit_enforced(self) -> None:
        limited_app = create_app(db_path=self.db_path, rate_limit_per_min=3)
        limited_client = TestClient(limited_app)
        for _ in range(3):
            r = limited_client.get("/api/v1/detectors")
            self.assertEqual(r.status_code, 200)
        r4 = limited_client.get("/api/v1/detectors")
        self.assertEqual(r4.status_code, 429)


if __name__ == "__main__":
    unittest.main()

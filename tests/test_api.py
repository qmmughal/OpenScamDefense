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

    def test_m2_email_image_and_models_endpoints(self) -> None:
        e_resp = self.client.post(
            "/api/v1/analyze/email",
            json={
                "raw_email": (
                    'From: "PayPal Support" <alert@evil-mailer.xyz>\n'
                    "Subject: Account Suspended\n\n"
                    "Verify your account at https://paypa1-check.xyz/login"
                ),
                "save_to_history": False,
            },
        )
        self.assertEqual(e_resp.status_code, 200)
        self.assertIn(e_resp.json()["risk_category"], ["high", "critical"])

        m_resp = self.client.get("/api/v1/models")
        self.assertEqual(m_resp.status_code, 200)
        model_ids = {m["model_id"] for m in m_resp.json()}
        self.assertIn("local-statistical-nb-v1", model_ids)

        c_resp = self.client.get("/api/v1/models/local-statistical-nb-v1/compatibility")
        self.assertEqual(c_resp.status_code, 200)
        self.assertTrue(c_resp.json()["compatible"])

        # Multipart PNG QR upload check
        import io
        import cv2
        from PIL import Image

        enc = cv2.QRCodeEncoder.create()
        mat = enc.encode("https://paypa1-security-verify.xyz/signin")
        padded = cv2.copyMakeBorder(mat, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
        resized = cv2.resize(padded, (256, 256), interpolation=cv2.INTER_NEAREST)
        buf = io.BytesIO()
        Image.fromarray(resized).convert("RGB").save(buf, format="PNG")

        i_resp = self.client.post(
            "/api/v1/analyze/image",
            files={"file": ("qr.png", buf.getvalue(), "image/png")},
            data={"save_to_history": "false"},
        )
        self.assertEqual(i_resp.status_code, 200)
        self.assertIn(i_resp.json()["risk_category"], ["high", "critical"])


if __name__ == "__main__":
    unittest.main()

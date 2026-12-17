"""Tests for OpenScamDesktop core (manual clipboard, drag-drop, encrypted store) and expanded Python SDK."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))

from cryptography.fernet import Fernet

from openscamdefense.api.app import create_app
from openscamdefense.core.models import RiskCategory
from openscamdefense.desktop import OpenScamDesktopApp
from openscamdefense_sdk import (
    AsyncOpenScamDefenseClient,
    LocalOpenScamDefenseClient,
    OpenScamDefenseClient,
)


class DesktopAndSDKTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_desktop_manual_clipboard_and_drop_inspector(self) -> None:
        key = Fernet.generate_key().decode("ascii")
        desktop_app = OpenScamDesktopApp(
            data_dir=self.root / "desktop_data",
            storage_encryption_key=key,
        )

        # Silent passive clipboard call must fail without user trigger or explicit opt-in
        with self.assertRaises(PermissionError):
            desktop_app.scan_clipboard("https://paypa1-verify.xyz", user_triggered=False)

        # Explicit user-triggered clipboard check works offline
        clip_res = desktop_app.scan_clipboard(
            "Urgent: verify OTP and send Apple gift card now",
            user_triggered=True,
            save_to_history=True,
        )
        self.assertIn(clip_res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})

        # Drag-and-drop file inspection (.txt & .eml)
        eml_file = self.root / "phish.eml"
        eml_file.write_text(
            "From: \"PayPal Security\" <alert@evil-phish.xyz>\n"
            "Reply-To: collect@fast-creds.top\n"
            "Authentication-Results: mx.example.org; spf=fail\n"
            "Subject: Immediate Verification Required\n"
            "Content-Type: text/plain\n\n"
            "Verify your password immediately.",
            encoding="utf-8",
        )
        eml_res = desktop_app.inspect_dropped_file(eml_file)
        self.assertIn(eml_res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})

        tray = desktop_app.tray_status()
        self.assertTrue(tray.offline_ready)
        self.assertTrue(tray.encrypted_history_enabled)
        self.assertFalse(tray.silent_monitoring_enabled)

    def test_expanded_python_sdk_sync_async_and_local(self) -> None:
        app = create_app(db_path=self.root / "api_hist.db")
        seen_headers = {}

        transport = httpx.ASGITransport(app=app)

        # Verify sync batch, countries, intel, guard tool via FastAPI ASGI
        sync_asgi_transport = httpx.MockTransport(
            lambda req: self._route_through_testclient(app, req, seen_headers)
        )
        with OpenScamDefenseClient(
            api_key="sdk-key-123",
            client_version="0.9.0",
            transport=sync_asgi_transport,
        ) as client:
            batch = client.analyze_batch(
                [
                    {"text": "Send Apple gift card for customs"},
                    {"url": "https://www.wikipedia.org/"},
                ]
            )
            self.assertEqual(len(batch), 2)
            self.assertEqual(seen_headers.get("x-osd-api-key"), "sdk-key-123")
            self.assertEqual(seen_headers.get("x-osd-client-version"), "0.9.0")

            countries = client.list_countries()
            self.assertGreaterEqual(countries["count"], 13)

            guard = client.call_guard_tool(
                "check_payment_request", {"instruction_text": "Wire 500 USD", "amount": "500"}
            )
            self.assertTrue(guard["requires_human_approval"])

        async def _run_async() -> None:
            async with AsyncOpenScamDefenseClient(
                api_key="async-key",
                transport=transport,
            ) as aclient:
                res = await aclient.analyze_batch([{"text": "Send gift card urgently"}])
                self.assertEqual(len(res), 1)
                guard_res = await aclient.call_guard_tool(
                    "verify_domain", {"domain_or_url": "https://www.sbp.org.pk/"}
                )
                self.assertEqual(guard_res["decision"], "allow")

        asyncio.run(_run_async())

        local = LocalOpenScamDefenseClient()
        conv = local.analyze_conversation("Keep this secret.\nWire gift card immediately.")
        self.assertIn(conv["risk_category"], {"high", "critical"})
        local_guard = local.call_guard_tool("check_url", {"url": "https://paypa1-verify.xyz"})
        self.assertEqual(local_guard["decision"], "block")

    @staticmethod
    def _route_through_testclient(app, req: httpx.Request, seen_headers: dict) -> httpx.Response:
        from fastapi.testclient import TestClient

        for k, v in req.headers.items():
            seen_headers[k.lower()] = v
        tc = TestClient(app)
        resp = tc.request(
            method=req.method,
            url=str(req.url.raw_path.decode("ascii")),
            content=req.content,
            headers=dict(req.headers),
        )
        return httpx.Response(status_code=resp.status_code, content=resp.content, headers=dict(resp.headers))


if __name__ == "__main__":
    unittest.main()

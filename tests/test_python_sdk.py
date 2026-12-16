"""Tests for the standalone Python SDK (HTTP ASGI transport + embedded local mode)."""

import sys
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

SDK_ROOT = Path(__file__).resolve().parent.parent / "sdk" / "python"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from openscamdefense.api.app import create_app
from openscamdefense_sdk import (
    APIResponseError,
    AsyncOpenScamDefenseClient,
    LocalOpenScamDefenseClient,
    OpenScamDefenseClient,
)


class _SyncASGIBridge(httpx.BaseTransport):
    """Bridges synchronous httpx.Client calls directly into FastAPI TestClient."""

    def __init__(self, app) -> None:
        self._tc = TestClient(app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._tc.request(
            method=request.method,
            url=str(request.url.raw_path.decode("ascii")),
            headers=dict(request.headers),
            content=request.read(),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=resp.headers,
            content=resp.content,
        )


class TestPythonSDK(unittest.TestCase):
    def test_sync_http_client_via_asgi_transport(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            app = create_app(db_path=Path(tmpdir) / "sdk.db")
            transport = _SyncASGIBridge(app)
            with OpenScamDefenseClient(base_url="http://testserver", transport=transport) as client:
                health = client.health()
                self.assertEqual(health["status"], "ok")

                res = client.analyze_text("URGENT: Buy Apple gift cards now.")
                self.assertIn(res["risk_category"], ["high", "critical"])

                url_res = client.analyze_url("https://paypa1-verify.xyz/signin")
                self.assertIn(url_res["risk_category"], ["high", "critical"])

                with self.assertRaises(APIResponseError):
                    client.analyze_text("")

    def test_local_embedded_client(self) -> None:
        local = LocalOpenScamDefenseClient()
        res = local.analyze_email(
            'From: "PayPal" <alert@evil.xyz>\nSubject: Verify\n\nConfirm login immediately.'
        )
        self.assertIn(res["risk_category"], ["high", "critical"])


class TestAsyncPythonSDK(unittest.IsolatedAsyncioTestCase):
    async def test_async_client(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            app = create_app(db_path=Path(tmpdir) / "async_sdk.db")
            transport = httpx.ASGITransport(app=app)
            async with AsyncOpenScamDefenseClient(
                base_url="http://testserver", transport=transport
            ) as client:
                res = await client.analyze_url("https://www.irs.gov/payments")
                self.assertEqual(res["risk_category"], "low")


if __name__ == "__main__":
    unittest.main()

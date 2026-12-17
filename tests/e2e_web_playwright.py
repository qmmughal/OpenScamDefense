"""Real headless Chrome E2E test for the built OpenScamDefense React Web UI."""

from __future__ import annotations

import functools
import http.server
import os
import socket
import socketserver
import sys
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
WEB_DIST = ROOT / "web" / "dist"
CHROME_PATH = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass


def run_e2e() -> None:
    if not WEB_DIST.exists():
        raise RuntimeError("web/dist not found; run `npm run build` in web/ first.")
    if not CHROME_PATH.exists():
        raise RuntimeError(f"Chrome executable not found at {CHROME_PATH}")

    api_port = _free_port()
    web_port = _free_port()

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "e2e_history.db"
        os.environ["OSD_CORS_ORIGINS"] = f"http://127.0.0.1:{web_port},http://localhost:{web_port}"

        from openscamdefense.api.app import create_app

        app = create_app(db_path=db_path)
        uv_config = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="warning")
        api_server = uvicorn.Server(uv_config)
        api_thread = threading.Thread(target=api_server.run, daemon=True)
        api_thread.start()

        handler = functools.partial(_QuietHandler, directory=str(WEB_DIST))
        httpd = socketserver.TCPServer(("127.0.0.1", web_port), handler)
        web_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        web_thread.start()

        # Wait briefly for uvicorn socket
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", api_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    executable_path=str(CHROME_PATH),
                    headless=True,
                )
                page = browser.new_page()
                # Route default API port 8000 calls from prebuilt bundle to ephemeral api_port
                page.route(
                    "http://127.0.0.1:8000/**",
                    lambda route: route.continue_(
                        url=route.request.url.replace("127.0.0.1:8000", f"127.0.0.1:{api_port}")
                    ),
                )

                page.goto(f"http://127.0.0.1:{web_port}/", wait_until="networkidle")
                assert "Privacy Guarantee" in page.inner_text("body")

                # 1. Accessibility larger-text toggle
                toggle = page.get_by_role("button", name="Larger Text Size")
                toggle.click()
                assert page.locator(".app-shell.large-text").count() == 1

                # 2. Fake Bank SMS example -> check risk
                page.get_by_role("button", name="Example: Fake Bank SMS").click()
                page.get_by_role("button", name="Check Risk Now").click()
                page.locator(".result-card").wait_for(state="visible", timeout=5000)
                badge_text = page.locator(".result-card .risk-badge").first.inner_text()
                assert "CRITICAL" in badge_text or "HIGH" in badge_text

                # 3. URL check -> ensure suspicious URL is NOT rendered as clickable <a>
                page.get_by_role("tab", name="Check a Link (URL)").click()
                page.locator("#url-input").fill("https://paypa1-security-verify.xyz/signin")
                page.get_by_role("button", name="Check Risk Now").click()
                page.locator(".result-card").wait_for(state="visible", timeout=5000)
                assert page.locator(".result-card a[href*='paypa1']").count() == 0

                # 4. Email check with opt-in Save -> verify History -> Delete
                page.get_by_role("tab", name="Check an Email").click()
                page.get_by_role("button", name="Example: Phishing Email (.eml)").click()
                page.locator("input[type='checkbox']").check()
                page.get_by_role("button", name="Check Risk Now").click()
                page.locator(".result-card").wait_for(state="visible", timeout=5000)

                page.get_by_role("tab", name="Saved History").click()
                page.locator(".history-item").first.wait_for(state="visible", timeout=5000)
                page.locator(".history-item button.btn-danger").first.click()
                page.wait_for_timeout(300)
                assert page.locator(".history-item").count() == 0

                # 5. Call / Voicemail tab check + Local Engine status panel
                page.get_by_role("tab", name="Call / Voicemail").click()
                page.get_by_role("button", name="Example: Scam Phone Call").click()
                page.get_by_role("button", name="Check Risk Now").click()
                page.locator(".result-card").wait_for(state="visible", timeout=5000)
                audio_badge = page.locator(".result-card .risk-badge").first.inner_text()
                assert "CRITICAL" in audio_badge or "HIGH" in audio_badge
                assert "Local Engine" in page.inner_text("body")

                browser.close()
                print("Playwright real Chrome E2E verification PASSED (5/5 user flows).")
        finally:
            api_server.should_exit = True
            httpd.shutdown()
            httpd.server_close()
            api_thread.join(timeout=3)


if __name__ == "__main__":
    run_e2e()

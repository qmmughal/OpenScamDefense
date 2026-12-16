"""Unit tests for OfflineURLDetector including zero-network proof."""

import socket
import unittest
from unittest.mock import patch

from openscamdefense.core.models import InputType, ScamCategory
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.detectors.url_analyzer import OfflineURLDetector


class TestOfflineURLDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = OfflineURLDetector()

    def _run(self, url: str):
        ctx = AnalysisContext(input_type=InputType.URL, target_url=url)
        return self.detector.analyze(ctx)

    def test_zero_network_calls_made(self) -> None:
        """Prove OfflineURLDetector never touches sockets or DNS."""
        def forbid_network(*args, **kwargs):
            raise AssertionError("OfflineURLDetector must never open sockets or resolve DNS!")

        with patch.object(socket, "socket", side_effect=forbid_network), patch.object(
            socket, "getaddrinfo", side_effect=forbid_network
        ):
            res = self._run("https://xn--pple-43d.com/login")
            self.assertTrue(len(res.indicators) >= 1)

    def test_detects_punycode_homograph(self) -> None:
        res = self._run("https://xn--pple-43d.com/signin")
        cats = {i.category for i in res.indicators}
        self.assertIn(ScamCategory.HOMOGRAPH_IMPERSONATION, cats)

    def test_detects_greek_homograph(self) -> None:
        res = self._run("https://www.gοοgle.com/login")
        ids = {i.id for i in res.indicators}
        self.assertIn("url_unicode_homograph", ids)

    def test_detects_leetspeak_typosquat(self) -> None:
        res = self._run("https://paypa1-security-verify.xyz/signin")
        ids = {i.id for i in res.indicators}
        self.assertTrue(
            "url_brand_subdomain_or_hyphen" in ids or "url_brand_typosquat" in ids
        )

    def test_detects_userinfo_at_deception(self) -> None:
        res = self._run("https://www.paypal.com@evil-login.xyz/auth")
        ids = {i.id for i in res.indicators}
        self.assertIn("url_userinfo_deception", ids)

    def test_detects_raw_and_metadata_ip(self) -> None:
        r_pub = self._run("http://93.184.216.34/login")
        self.assertIn("url_raw_ip_host", {i.id for i in r_pub.indicators})

        r_meta = self._run("http://169.254.169.254/latest/meta-data/")
        self.assertIn("url_private_or_metadata_ip", {i.id for i in r_meta.indicators})

    def test_detects_dangerous_scheme_and_double_extension(self) -> None:
        r_js = self._run("javascript:alert(1)")
        self.assertIn("url_dangerous_scheme", {i.id for i in r_js.indicators})

        r_exe = self._run("https://example.org/files/statement.pdf.exe")
        self.assertIn("url_double_extension_payload", {i.id for i in r_exe.indicators})

    def test_official_domains_do_not_false_positive(self) -> None:
        for safe_url in [
            "https://www.paypal.com/signin",
            "https://www.irs.gov/payments",
            "https://support.apple.com/en-us",
            "https://github.com/explore",
        ]:
            res = self._run(safe_url)
            self.assertEqual(len(res.indicators), 0, f"Unexpected indicators for {safe_url}: {res.indicators}")


if __name__ == "__main__":
    unittest.main()

"""Unit and pipeline integration tests for EmailDetector."""

import unittest

from openscamdefense.core.models import InputType, RiskCategory, ScamCategory
from openscamdefense.core.pipeline import DetectionPipeline


class TestEmailDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = DetectionPipeline()

    def test_detects_spoofed_display_name_reply_to_and_html_mismatch(self) -> None:
        raw_eml = (
            'From: "PayPal Security" <alerts@evil-mailer.xyz>\n'
            "Reply-To: collector@creds-harvest.top\n"
            "Return-Path: <bounce@evil-mailer.xyz>\n"
            "Authentication-Results: mx.example.org; spf=fail; dkim=fail; dmarc=fail\n"
            "Subject: Urgent: Account Restricted\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            '<html><body><p>Click <a href="https://paypa1-verify.xyz/login">'
            "https://www.paypal.com/signin</a> immediately to verify your account.</p></body></html>"
        )
        res = self.pipeline.analyze_email(raw_eml)
        self.assertEqual(res.input_type, InputType.EMAIL)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        ids = {i.id for i in res.indicators}
        self.assertIn("email_display_name_spoof", ids)
        self.assertIn("email_reply_to_mismatch", ids)
        self.assertIn("email_auth_failure", ids)
        self.assertIn("email_html_anchor_mismatch", ids)

    def test_detects_dangerous_double_extension_attachment(self) -> None:
        raw_eml = (
            "From: Billing <billing@example.org>\n"
            "Subject: Invoice attached\n"
            "MIME-Version: 1.0\n"
            'Content-Type: multipart/mixed; boundary="b1"\n\n'
            "--b1\n"
            "Content-Type: text/plain\n\n"
            "See attached invoice.\n"
            "--b1\n"
            "Content-Type: application/octet-stream\n"
            'Content-Disposition: attachment; filename="invoice_2026.pdf.exe"\n\n'
            "MZ-dummy-not-executed\n"
            "--b1--\n"
        )
        res = self.pipeline.analyze_email(raw_eml)
        ids = {i.id for i in res.indicators}
        self.assertIn("email_dangerous_attachment", ids)
        self.assertIn(ScamCategory.PHISHING, res.scam_categories)

    def test_legitimate_email_stays_low_risk(self) -> None:
        raw_eml = (
            'From: "GitHub" <noreply@github.com>\n'
            "Reply-To: noreply@github.com\n"
            "Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\n"
            "Subject: Weekly repository digest\n"
            "Content-Type: text/plain; charset=utf-8\n\n"
            "Here is your weekly digest of repositories you follow. Visit https://github.com/explore\n"
        )
        res = self.pipeline.analyze_email(raw_eml)
        self.assertEqual(res.risk_category, RiskCategory.LOW)
        self.assertEqual(len(res.indicators), 0)


if __name__ == "__main__":
    unittest.main()

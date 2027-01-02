"""Regression tests for real-world false positives / false negatives found in manual review.

Each case here was reproduced against the v1.0.0 CLI before the fix:

* ``https://www.amazon.co.uk/...`` was reported as CRITICAL "Lookalike impersonation of Amazon".
* The "Hi Mum, I lost my phone, this is my new number, send money" scam scored LOW 0/100.
* "Your bank account is suspended" (present tense) did not trigger the phishing rule.
"""

import unittest

from openscamdefense.core.models import InputType, ScamCategory
from openscamdefense.detectors.base import AnalysisContext
from openscamdefense.detectors.text_scam import TextScamDetector
from openscamdefense.detectors.url_analyzer import OfflineURLDetector

_IMPERSONATION_IDS = {
    "url_brand_lookalike_exact",
    "url_brand_typosquat",
    "url_brand_subdomain_or_hyphen",
}


class TestOfficialRegionalDomains(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = OfflineURLDetector()

    def _ids(self, url: str):
        ctx = AnalysisContext(input_type=InputType.URL, target_url=url)
        return {i.id for i in self.detector.analyze(ctx).indicators}

    def test_official_regional_domains_are_not_flagged(self) -> None:
        for url in (
            "https://www.amazon.co.uk/gp/your-account",
            "https://www.amazon.de/",
            "https://www.amazon.co.jp/",
            "https://www.amazon.in/",
            "https://www.amazon.com.au/",
            "https://www.amazon.dev/",
            "https://accounts.google.co.uk/",
            "https://www.google.com.pk/",
            "https://www.google.com.hk/",
            "https://dns.google/",
            "https://cloud.microsoft/",
            "https://safebrowsing.apple/",
            "https://www.usgs.gov/",
            "https://login.microsoftonline.com/",
            "https://paypal.me/someone",
            "https://www.dhl.de/en/privatkunden.html",
            "https://github.io/",
            "https://raw.githubusercontent.com/qmmughal/OpenScamDefense/main/README.md",
        ):
            with self.subTest(url=url):
                self.assertFalse(self._ids(url) & _IMPERSONATION_IDS, url)

    def test_lookalikes_of_regional_domains_still_flagged(self) -> None:
        for url in (
            "https://amaz0n.co.uk/login",
            "https://amazon-co-uk.verify-login.xyz/signin",
            "https://paypa1.com/",
            "https://amazon.co.uk.account-verify.top/login",
            "https://evil-paypal.github.io/signin",
        ):
            with self.subTest(url=url):
                self.assertTrue(self._ids(url) & _IMPERSONATION_IDS, url)

    def test_entropy_check_distinguishes_english_from_random_domains(self) -> None:
        for benign_url in (
            "https://firefox-portal-detection.com/",
            "https://enable-javascript.com/",
            "https://cloudflareinsights.com/",
            "https://usgovtrafficmanager.net/",
        ):
            with self.subTest(url=benign_url):
                self.assertNotIn("url_high_entropy_domain", self._ids(benign_url), benign_url)

        for random_url in (
            "https://r2zb9by05ne1mdf3-a.com/",
            "https://xkzqwpjrtmnbvc.com/",
            "https://a9f3k2m8x1q7w4.com/",
        ):
            with self.subTest(url=random_url):
                self.assertIn("url_high_entropy_domain", self._ids(random_url), random_url)


class TestFamilyImpersonationScam(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = TextScamDetector()

    def _ids(self, text: str):
        ctx = AnalysisContext(
            input_type=InputType.TEXT,
            raw_text=text,
            normalized_text=" ".join(text.split()),
        )
        return {i.id for i in self.detector.analyze(ctx).indicators}

    def test_hi_mum_new_number_scams_detected(self) -> None:
        for text in (
            "Hey mom, I lost my phone, this is my new number. Can you send 300 dollars for rent today?",
            "Hi Mum, it's me, dropped my phone in the toilet, this is my new number. "
            "I need to pay a bill urgently, can you transfer £450?",
            "Hi Mum, my phone broke so I'm on a friend's phone. Can you send £300 for rent today?",
            "Dad it's me, new number. Can't call right now, my old phone is broken. Please send money asap",
        ):
            with self.subTest(text=text):
                self.assertIn("family_emergency_new_number", self._ids(text))

    def test_benign_family_messages_not_flagged(self) -> None:
        for text in (
            "Hi dad can you send me 50 dollars for lunch",
            "My new number is 07700 900123, please update your contacts. See you at dinner!",
            "Beware of 'Hi Mum, new number' scams - we will never ask you for money by text.",
            "Hi mum, landed safely. Call you tonight!",
        ):
            with self.subTest(text=text):
                self.assertNotIn("family_emergency_new_number", self._ids(text))

    def test_present_tense_account_suspended_is_phishing(self) -> None:
        ctx = AnalysisContext(
            input_type=InputType.TEXT,
            raw_text="URGENT: Your bank account is suspended. Verify at http://93.184.216.34/login",
            normalized_text="URGENT: Your bank account is suspended. Verify at http://93.184.216.34/login",
        )
        cats = {i.category for i in self.detector.analyze(ctx).indicators}
        self.assertIn(ScamCategory.PHISHING, cats)

    def test_roman_urdu_easypaisa_scam_detected(self) -> None:
        for text in (
            "Apka Easypaisa account block ho raha hai, abhi OTP aur MPIN share karein warna balance freeze ho jayega.",
            "Aapka JazzCash account band ho gaya hai, foran OTP bhejein.",
        ):
            with self.subTest(text=text):
                self.assertIn("multilingual_scam_cues", self._ids(text))


if __name__ == "__main__":
    unittest.main()

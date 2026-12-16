"""Tests for moderated community reports and anti-poisoning controls."""

import tempfile
import unittest
from pathlib import Path

from openscamdefense.core.community import (
    CommunityReportStatus,
    CommunityReportStore,
    CommunityReportSubmission,
    ModerationError,
)
from openscamdefense.core.models import ScamCategory
from openscamdefense.protocol.schema import IndicatorType


class TestCommunityModeration(unittest.TestCase):
    def test_anti_poisoning_and_quorum_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = CommunityReportStore(db_path=Path(tmpdir) / "comm.db")

            # 1. Blocks official protected domains from community poisoning
            with self.assertRaises(ModerationError):
                store.submit(
                    CommunityReportSubmission(
                        indicator_type=IndicatorType.DOMAIN,
                        pattern_value="paypal.com",
                        scam_category=ScamCategory.PHISHING,
                        description="Attempt to poison official domain",
                        reporter_id="attacker",
                    )
                )

            # 2. Blocks PII submissions
            with self.assertRaises(ValueError):
                store.submit(
                    CommunityReportSubmission(
                        indicator_type=IndicatorType.DOMAIN,
                        pattern_value="alice@example.com",
                        scam_category=ScamCategory.PHISHING,
                        description="Should fail due to personal email",
                        reporter_id="reporter_1",
                    )
                )

            # 3. Enforces quorum=2 distinct reviewers (no self-approval or double vote)
            rec = store.submit(
                CommunityReportSubmission(
                    indicator_type=IndicatorType.DOMAIN,
                    pattern_value="fake-bank-login.xyz",
                    scam_category=ScamCategory.PHISHING,
                    description="Synthetic phishing domain submission",
                    reporter_id="reporter_1",
                )
            )
            self.assertEqual(rec.status, CommunityReportStatus.SUBMITTED)

            with self.assertRaises(ModerationError):
                store.review(rec.report_id, "reporter_1", "approve")

            after_one = store.review(rec.report_id, "mod_1", "approve")
            self.assertEqual(after_one.status, CommunityReportStatus.UNDER_REVIEW)

            with self.assertRaises(ModerationError):
                store.review(rec.report_id, "mod_1", "approve")

            verified = store.review(rec.report_id, "mod_2", "approve")
            self.assertEqual(verified.status, CommunityReportStatus.VERIFIED)
            self.assertEqual(len(store.export_verified_indicators()), 1)

            # 4. Revocation removes indicator from verified exports
            revoked = store.revoke(rec.report_id, "Confirmed false positive after review")
            self.assertEqual(revoked.status, CommunityReportStatus.REVOKED)
            self.assertEqual(len(store.export_verified_indicators()), 0)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the reproducible real-world SMS/text benchmark evaluator."""

from __future__ import annotations

import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openscamdefense.benchmarks.real_world_text_eval import (
    evaluate_real_world_sms,
    format_real_world_text_markdown,
    load_sms_tsv,
    main as eval_main,
)


class TestRealWorldSmsBenchmark(unittest.TestCase):
    def test_loader_parses_tab_separated_sms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tsv = Path(tmp) / "SMSSpamCollection"
            tsv.write_text(
                "ham\tSee you at dinner tonight!\n"
                "spam\tURGENT! You have won a £1,000 cash prize! Call 09061701461 to claim.\n"
                "malformed line without tab\n",
                encoding="utf-8",
            )
            rows = load_sms_tsv(tsv)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][0], 0)
            self.assertEqual(rows[1][0], 1)

    def test_evaluation_is_strictly_offline_and_report_hides_raw_sms(self) -> None:
        rows = [
            (0, "PRIVATE_HAM_TOKEN_111 Hey are we still meeting at 6pm?"),
            (0, "PRIVATE_HAM_TOKEN_222 Thanks for sending the slides earlier."),
            (1, "PRIVATE_SPAM_TOKEN_333 URGENT! You have won a £1,000 cash prize! Call 09061701461 to claim."),
            (1, "PRIVATE_SPAM_TOKEN_444 FREE polyphonic ringtone! Text TONE to 87121."),
        ]

        def forbid_network(*args, **kwargs):
            raise AssertionError("Real-world SMS evaluation must never open sockets or resolve DNS!")

        with patch.object(socket, "socket", side_effect=forbid_network), patch.object(
            socket, "getaddrinfo", side_effect=forbid_network
        ):
            report = evaluate_real_world_sms(rows, include_ml_providers=False)

        self.assertEqual(report["total_messages"], 4)
        self.assertEqual(report["ham_messages"], 2)
        self.assertEqual(report["spam_messages"], 2)
        rules_res = report["providers"][0]
        self.assertEqual(rules_res["at_moderate_plus"]["fp"], 0)
        self.assertEqual(rules_res["at_moderate_plus"]["tp"], 1)

        md = format_real_world_text_markdown(report)
        self.assertIn("Real-World Offline SMS / Text Benchmark", md)
        for token in ("PRIVATE_HAM_TOKEN_111", "PRIVATE_HAM_TOKEN_222", "PRIVATE_SPAM_TOKEN_333", "PRIVATE_SPAM_TOKEN_444"):
            self.assertNotIn(token, md)

    def test_cli_offline_mode_writes_markdown_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tsv = root / "sms.tsv"
            out_md = root / "out.md"
            out_json = root / "out.json"
            tsv.write_text(
                "ham\tLunch at noon?\n"
                "spam\tYou have won a £500 cash prize! Call 08001234567 to claim.\n",
                encoding="utf-8",
            )
            code = eval_main(
                [
                    "--dataset",
                    str(tsv),
                    "--rules-only",
                    "--output",
                    str(out_md),
                    "--json-out",
                    str(out_json),
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(out_md.exists())
            self.assertTrue(out_json.exists())


if __name__ == "__main__":
    unittest.main()

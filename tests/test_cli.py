"""CLI tests using Click's CliRunner."""

import json
import unittest

from click.testing import CliRunner

from openscamdefense.cli.main import main


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.runner = CliRunner()

    def test_info_command(self) -> None:
        res = self.runner.invoke(main, ["info"])
        self.assertEqual(res.exit_code, 0)
        self.assertIn("OpenScamDefense", res.output)
        self.assertIn("text_scam_detector", res.output)

    def test_analyze_text_json_and_exit_code(self) -> None:
        res = self.runner.invoke(
            main,
            [
                "analyze-text",
                "URGENT: Your bank account has been suspended. Send Apple gift card code.",
                "--json",
                "--exit-code",
            ],
        )
        self.assertEqual(res.exit_code, 2)
        payload = json.loads(res.output)
        self.assertIn(payload["risk_category"], ["high", "critical"])

    def test_analyze_url_json(self) -> None:
        res = self.runner.invoke(
            main,
            ["analyze-url", "https://www.paypal.com/signin", "--json", "--exit-code"],
        )
        self.assertEqual(res.exit_code, 0)
        payload = json.loads(res.output)
        self.assertEqual(payload["risk_category"], "low")


if __name__ == "__main__":
    unittest.main()

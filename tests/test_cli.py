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

    def test_analyze_batch_valid_and_malformed_jsonl(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inp = root / "batch.jsonl"
            out = root / "results.jsonl"
            inp.write_text(
                "\n".join(
                    [
                        json.dumps({"id": "m1", "text": "Hey mom, I lost my phone, this is my new number. Can you send £300 for rent today?"}),
                        json.dumps({"id": "m2", "url": "https://www.amazon.co.uk/gp/your-account"}),
                        "{not valid json SENSITIVE_SECRET_TOKEN_999",
                        json.dumps({"id": "m3"}),
                        json.dumps({"id": "m4", "url": "https://paypa1-security-verify.xyz/signin"}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            res = self.runner.invoke(
                main,
                [
                    "analyze-batch",
                    "--input-file",
                    str(inp),
                    "--output-file",
                    str(out),
                    "--min-risk",
                    "high",
                    "--json",
                ],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            summary = json.loads(res.output)
            self.assertEqual(summary["processed"], 3)
            self.assertEqual(summary["malformed"], 2)
            self.assertEqual(summary["emitted"], 2)
            self.assertEqual(summary["counts"]["low"], 1)
            self.assertEqual(summary["counts"]["high"] + summary["counts"]["critical"], 2)

            # Raw input bodies must never be leaked to stdout or output JSONL
            self.assertNotIn("SENSITIVE_SECRET_TOKEN_999", res.output)
            out_text = out.read_text(encoding="utf-8")
            self.assertNotIn("SENSITIVE_SECRET_TOKEN_999", out_text)
            records = [json.loads(line) for line in out_text.splitlines() if line.strip()]
            self.assertEqual(len(records), 4)  # 2 emitted high/critical + 2 malformed error markers
            self.assertEqual(records[0]["id"], "m1")
            self.assertEqual(records[1]["error"], "malformed_json")
            self.assertEqual(records[2]["error"], "missing_text_and_url")
            self.assertEqual(records[3]["id"], "m4")

    def test_analyze_batch_empty_file_and_bounds(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.jsonl"
            empty.write_text("", encoding="utf-8")
            res = self.runner.invoke(main, ["analyze-batch", "--input-file", str(empty), "--json"])
            self.assertEqual(res.exit_code, 0, res.output)
            summary = json.loads(res.output)
            self.assertEqual(summary["processed"], 0)
            self.assertEqual(summary["malformed"], 0)

            big = root / "big.jsonl"
            big.write_text('{"text":"hello"}\n' * 5, encoding="utf-8")
            res_size = self.runner.invoke(
                main,
                ["analyze-batch", "--input-file", str(big), "--max-bytes", "10"],
            )
            self.assertNotEqual(res_size.exit_code, 0)

            res_lines = self.runner.invoke(
                main,
                ["analyze-batch", "--input-file", str(big), "--max-lines", "2", "--json"],
            )
            self.assertEqual(res_lines.exit_code, 0, res_lines.output)
            lim = json.loads(res_lines.output)
            self.assertEqual(lim["processed"], 2)
            self.assertTrue(lim["truncated"])


if __name__ == "__main__":
    unittest.main()

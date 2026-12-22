"""Unit tests for the reproducible real-world URL benchmark evaluator."""

from __future__ import annotations

import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openscamdefense.benchmarks.real_world_url_eval import (
    evaluate_real_world_urls,
    format_real_world_markdown,
    load_openphish_urls,
    load_phishtank_urls,
    load_tranco_urls,
    main as eval_main,
)


class TestRealWorldUrlBenchmark(unittest.TestCase):
    def test_loaders_parse_and_deduplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            op_file = root / "openphish.txt"
            op_file.write_text(
                "\n".join(
                    [
                        "https://paypa1-verify.xyz/signin",
                        "https://paypa1-verify.xyz/signin",
                        "not-a-url",
                        "https://random-phish.pages.dev/portal",
                    ]
                ),
                encoding="utf-8",
            )
            pt_file = root / "phishtank.csv"
            pt_file.write_text(
                "phish_id,url,verified\n"
                "1,https://amaz0n-login.top/auth,yes\n"
                "2,https://amaz0n-login.top/auth,yes\n"
                "3,https://shop-fake.vercel.app/pay,yes\n",
                encoding="utf-8",
            )
            tr_file = root / "tranco.csv"
            tr_file.write_text("1,google.com\n2,amazon.co.uk\n3,usgs.gov\n4,bit.ly\n", encoding="utf-8")

            self.assertEqual(len(load_openphish_urls(op_file)), 2)
            self.assertEqual(len(load_phishtank_urls(pt_file, limit=10)), 2)
            self.assertEqual(
                load_tranco_urls(tr_file, limit=10),
                ["https://google.com/", "https://amazon.co.uk/", "https://usgs.gov/", "https://bit.ly/"],
            )

    def test_evaluation_is_strictly_offline_and_report_hides_phishing_urls(self) -> None:
        tranco_urls = ["https://google.com/", "https://dns.google/", "https://usgs.gov/", "https://bit.ly/"]
        openphish_urls = [
            "https://paypa1-verify.xyz/secret-phish-token-123",
            "https://unseen-login-portal.pages.dev/secret-phish-token-456",
        ]
        phishtank_urls = [
            "https://amaz0n-billing.top/secret-phish-token-789",
            "https://clean-looking.vercel.app/secret-phish-token-000",
        ]

        def forbid_network(*args, **kwargs):
            raise AssertionError("Real-world URL evaluation must never touch sockets or DNS!")

        with patch.object(socket, "socket", side_effect=forbid_network), patch.object(
            socket, "getaddrinfo", side_effect=forbid_network
        ):
            report = evaluate_real_world_urls(tranco_urls, openphish_urls, phishtank_urls)

        self.assertEqual(report["splits"]["tranco"]["total"], 4)
        self.assertEqual(report["splits"]["tranco"]["shortener_only_fps"], 1)
        self.assertEqual(report["splits"]["tranco"]["non_shortener_fp_rate"], 0.0)
        self.assertEqual(report["splits"]["openphish"]["moderate_plus"], 1)
        self.assertEqual(report["splits"]["openphish"]["missed_on_shared_hosting"], 1)
        self.assertEqual(report["splits"]["phishtank"]["moderate_plus"], 1)
        self.assertEqual(report["splits"]["phishtank"]["missed_on_shared_hosting"], 1)
        self.assertGreater(report["combined"]["pr_auc"], 0.5)

        md = format_real_world_markdown(report)
        self.assertIn("Real-World Offline URL Benchmark", md)
        # Safety invariant: active phishing URLs must never leak into the Markdown report
        for phish_url in openphish_urls + phishtank_urls:
            self.assertNotIn(phish_url, md)
        self.assertNotIn("secret-phish-token", md)

    def test_cli_offline_mode_writes_markdown_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            op = root / "op.txt"
            pt = root / "pt.csv"
            tr = root / "tr.csv"
            out_md = root / "out.md"
            out_json = root / "out.json"

            op.write_text("https://paypa1-verify.xyz/signin\n", encoding="utf-8")
            pt.write_text("phish_id,url\n1,https://amaz0n-login.top/auth\n", encoding="utf-8")
            tr.write_text("1,wikipedia.org\n", encoding="utf-8")

            code = eval_main(
                [
                    "--openphish",
                    str(op),
                    "--phishtank",
                    str(pt),
                    "--tranco",
                    str(tr),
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

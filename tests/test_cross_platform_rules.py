"""Tests for canonical rules engine, Ed25519 rule signing, offline PSL, and cross-platform golden fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from openscamdefense.core.domain_parser import OfflinePublicSuffixList, normalize_and_parse_url
from openscamdefense.core.models import RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.core.rule_engine import (
    parse_rule_bundle,
    sign_rule_bundle,
    verify_rule_bundle,
)

ROOT = Path(__file__).resolve().parents[1]


class TestCrossPlatformRulesAndDomainParser(unittest.TestCase):
    def test_compiled_js_bundle_in_sync_with_canonical_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "rules" / "compile_js_bundle.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_rule_bundle_ed25519_signing_expiry_and_dependency(self) -> None:
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("utf-8")
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")

        bundle = {
            "schema_version": "1.0.0",
            "bundle_id": "test_bundle",
            "bundle_version": "1.0.0",
            "rules": [
                {
                    "id": "expired_rule",
                    "version": "1.0.0",
                    "category": "phishing",
                    "severity": "medium",
                    "weight": 0.4,
                    "title": "Expired test rule",
                    "explanation": "Should be skipped after expiry timestamp.",
                    "recommended_action": "Ignore.",
                    "patterns": ["\\bexpiredtoken\\b"],
                    "expires_at": "2020-01-01T00:00:00Z",
                },
                {
                    "id": "dependent_rule",
                    "version": "1.0.0",
                    "category": "phishing",
                    "severity": "medium",
                    "weight": 0.4,
                    "title": "Depends on expired",
                    "explanation": "Should be dropped because dependency expired.",
                    "recommended_action": "Ignore.",
                    "patterns": ["\\bdeptoken\\b"],
                    "depends_on": ["expired_rule"],
                },
                {
                    "id": "active_rule",
                    "version": "1.0.0",
                    "category": "phishing",
                    "severity": "high",
                    "weight": 0.6,
                    "title": "Active test rule",
                    "explanation": "Remains active cleanly.",
                    "recommended_action": "Stay careful.",
                    "patterns": ["\\bactivetoken\\b"],
                },
            ],
        }
        signed = sign_rule_bundle(bundle, priv_pem, key_id="test-key")
        self.assertTrue(verify_rule_bundle(signed, pub_pem))

        tampered = json.loads(json.dumps(signed))
        tampered["rules"][2]["weight"] = 0.1
        self.assertFalse(verify_rule_bundle(tampered, pub_pem))

        compiled = parse_rule_bundle(bundle, now=datetime(2026, 12, 17, tzinfo=timezone.utc))
        self.assertEqual([r.rule_id for r in compiled], ["active_rule"])

    def test_offline_psl_ipv6_and_benign_idn(self) -> None:
        psl = OfflinePublicSuffixList.from_default()
        self.assertEqual(psl.extract_registrable("www.bbc.co.uk"), ("bbc.co.uk", "co.uk", "www"))
        self.assertEqual(psl.extract_registrable("org.github.io"), ("org.github.io", "github.io", ""))

        ipv6_mapped = normalize_and_parse_url("http://[::ffff:127.0.0.1]/admin")
        self.assertTrue(ipv6_mapped.is_ip)
        self.assertTrue(ipv6_mapped.ip_info["is_private_or_reserved"])

        idn_info = normalize_and_parse_url("https://xn--mnchen-3ya.de/rathaus")
        self.assertEqual(idn_info.unicode_host, "münchen.de")
        self.assertFalse(idn_info.has_mixed_scripts)

        pipeline = DetectionPipeline()
        res = pipeline.analyze_url("https://münchen.de/rathaus")
        self.assertEqual(res.risk_category, RiskCategory.LOW)
        self.assertEqual(len(res.indicators), 0)

    def test_python_pipeline_matches_golden_fixtures(self) -> None:
        fixtures = json.loads(
            (ROOT / "rules" / "tests" / "golden_fixtures.json").read_text(encoding="utf-8")
        )
        pipeline = DetectionPipeline()
        for fx in fixtures:
            if fx["text"] and fx["url"]:
                res = pipeline.analyze_text(fx["text"])  # also verify URL + text guard
                res = pipeline.analyze(
                    __import__("openscamdefense.core.models", fromlist=["AnalysisRequest"]).AnalysisRequest(
                        text=fx["text"], url=fx["url"]
                    )
                )
            elif fx["text"]:
                res = pipeline.analyze_text(fx["text"])
            else:
                res = pipeline.analyze_url(fx["url"])

            self.assertIn(
                res.risk_category.value,
                fx["expected_categories"],
                f"Golden fixture {fx['id']} mismatch: got {res.risk_category.value} ({res.risk_score})",
            )
            found_ids = {i.id for i in res.indicators}
            for req_id in fx["required_indicator_ids"]:
                self.assertIn(req_id, found_ids, f"Fixture {fx['id']} missing {req_id} in {found_ids}")


if __name__ == "__main__":
    unittest.main()

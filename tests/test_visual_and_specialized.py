"""Tests for VisualPhishingDetector screenshot fusion and specialized fraud rules/calldata checks."""

from __future__ import annotations

import io
import unittest

from PIL import Image, ImageDraw

from openscamdefense.core.models import RiskCategory
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.qr_and_image import CallableOCRBackend
from openscamdefense.detectors.specialized import analyze_public_crypto_payload


class TestVisualAndSpecialized(unittest.TestCase):
    def test_visual_phishing_form_and_brand_mismatch_fusion(self) -> None:
        img = Image.new("RGB", (600, 400), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        # Draw two realistic rectangular form input fields
        draw.rectangle([80, 120, 460, 162], outline=(20, 20, 20), width=3)
        draw.rectangle([80, 185, 460, 227], outline=(20, 20, 20), width=3)
        buf = io.BytesIO()
        img.save(buf, format="PNG")

        ocr = CallableOCRBackend(
            lambda _im: "PayPal Account Security — Sign In\nEnter Password and Card Number\nhttps://paypa1-auth-check.xyz/login"
        )
        pipeline = DetectionPipeline()
        res = pipeline.analyze_image(buf.getvalue(), ocr_backend=ocr)
        self.assertEqual(res.risk_category, RiskCategory.CRITICAL)
        ids = {i.id for i in res.indicators}
        self.assertIn("visual_brand_domain_mismatch", ids)
        self.assertIn("visual_fake_login_form", ids)
        self.assertIn("visual_fake_payment_page", ids)

    def test_specialized_fraud_rules_and_public_crypto_calldata(self) -> None:
        pipeline = DetectionPipeline()
        scam_samples = [
            "Guaranteed work visa processing: pay the embassy clearance fee via gift card today.",
            "Annual antivirus auto-renewal charged $499 to your card! Call toll-free immediately to cancel and refund.",
            "Emergency charity for earthquake victims: send USDT directly to our Telegram DM wallet.",
            "Can recover stolen crypto and hack back your disabled account; DM me on Telegram for upfront software fee.",
            "Guaranteed loan approval, no credit check loan; just send an insurance fee deposit via gift card first.",
            "Blue tick approval pending: submit your copyright violation appeal form and login now.",
            "Connect wallet to claim airdrop and sign unlimited token approval via Permit2.",
            "Warehouse liquidation 90% off designer bags! Bank transfer only, no card payments.",
        ]
        for txt in scam_samples:
            res = pipeline.analyze_text(txt)
            self.assertIn(
                res.risk_category,
                {RiskCategory.MODERATE, RiskCategory.HIGH, RiskCategory.CRITICAL},
                f"Expected specialized fraud signal for: {txt}",
            )

        # Public EVM unlimited ERC-20 approve calldata check (never requests seed phrases/keys)
        calldata_sample = (
            "Review transaction data: "
            "0x095ea7b30000000000000000000000001111111111111111111111111111111111111111"
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        )
        res_cd = pipeline.analyze_text(calldata_sample)
        self.assertEqual(res_cd.risk_category, RiskCategory.CRITICAL)
        self.assertIn("crypto_unlimited_erc20_approve_calldata", {i.id for i in res_cd.indicators})

        inds_nft, _ = analyze_public_crypto_payload(
            "0xa22cb4650000000000000000000000002222222222222222222222222222222222222222"
            + "0".zfill(63)
            + "1"
        )
        self.assertEqual(inds_nft[0].id, "crypto_set_approval_for_all_calldata")


if __name__ == "__main__":
    unittest.main()

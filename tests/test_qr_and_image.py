"""Unit and integration tests for offline QR extraction, image bounds, and OCR fusion."""

import io
import os
import unittest

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from openscamdefense.core.models import InputType, RiskCategory, UncertaintyLevel
from openscamdefense.core.pipeline import DetectionPipeline
from openscamdefense.detectors.qr_and_image import (
    CallableOCRBackend,
    ImageValidationError,
    RapidOCRBackend,
    UnavailableOCRBackend,
    validate_image_bytes,
)


def _make_qr_png(payload: str) -> bytes:
    enc = cv2.QRCodeEncoder.create()
    mat = enc.encode(payload)
    # Add clean white quiet zone and upscale so OpenCV QRCodeDetector decodes reliably
    padded = cv2.copyMakeBorder(mat, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
    resized = cv2.resize(padded, (320, 320), interpolation=cv2.INTER_NEAREST)
    img = Image.fromarray(resized).convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestQRAndImageDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = DetectionPipeline()

    def test_decodes_scam_qr_code_offline(self) -> None:
        png_bytes = _make_qr_png("https://paypa1-security-verify.xyz/signin")
        res = self.pipeline.analyze_qr(png_bytes)
        self.assertEqual(res.input_type, InputType.QR)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})
        ids = {i.id for i in res.indicators}
        self.assertIn("qr_url_extracted", ids)
        self.assertTrue("url_brand_subdomain_or_hyphen" in ids or "url_brand_typosquat" in ids)

    def test_decodes_crypto_payment_qr_uri(self) -> None:
        png_bytes = _make_qr_png("bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh?amount=0.5")
        res = self.pipeline.analyze_qr(png_bytes)
        ids = {i.id for i in res.indicators}
        self.assertIn("qr_payment_uri_detected", ids)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})

    def test_ocr_backend_fusion_detects_screenshot_scam_text(self) -> None:
        img = Image.new("RGB", (300, 120), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")

        fake_ocr = CallableOCRBackend(
            lambda _im: "URGENT: Your bank account is suspended. Buy Apple gift cards now."
        )
        res = self.pipeline.analyze_image(buf.getvalue(), ocr_backend=fake_ocr)
        self.assertEqual(res.input_type, InputType.IMAGE)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})

    def test_real_rapidocr_extracts_and_flags_scam_screenshot(self) -> None:
        img = Image.new("RGB", (920, 260), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        font = ImageFont.load_default(size=30)
        draw.text(
            (30, 45),
            "URGENT: Your bank account is suspended.",
            fill=(0, 0, 0),
            font=font,
        )
        draw.text(
            (30, 125),
            "Buy Apple gift cards now to unlock it.",
            fill=(0, 0, 0),
            font=font,
        )
        buf = io.BytesIO()
        img.save(buf, format="PNG")

        backend = RapidOCRBackend()
        if not backend.is_available():
            if os.environ.get("OSD_REQUIRE_OPTIONAL_AI", "").strip() == "1":
                self.fail("RapidOCRBackend is required when OSD_REQUIRE_OPTIONAL_AI=1")
            self.skipTest("optional [ocr] dependency (rapidocr_onnxruntime) is not installed")
        self.assertTrue(backend.is_available())
        res = self.pipeline.analyze_image(buf.getvalue(), ocr_backend=backend)
        self.assertEqual(res.input_type, InputType.IMAGE)
        self.assertIn(res.risk_category, {RiskCategory.HIGH, RiskCategory.CRITICAL})

    def test_unavailable_ocr_raises_uncertainty_honestly(self) -> None:
        img = Image.new("RGB", (120, 120), color=(240, 240, 240))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        res = self.pipeline.analyze_image(buf.getvalue(), ocr_backend=UnavailableOCRBackend())
        self.assertEqual(res.uncertainty.level, UncertaintyLevel.HIGH)

    def test_rejects_invalid_magic_bytes(self) -> None:
        with self.assertRaises(ImageValidationError):
            validate_image_bytes(b"MZ-this-is-not-an-image")


if __name__ == "__main__":
    unittest.main()

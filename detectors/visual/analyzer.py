"""Offline screenshot layout, credential-form, payment-form, and brand-impersonation detector."""

from __future__ import annotations

import io
import re
from abc import ABC, abstractmethod
from typing import Dict, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image

from openscamdefense.core.domain_parser import normalize_and_parse_url
from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.core.rule_engine import load_brand_bundle
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

_BRAND_BUNDLE = load_brand_bundle()
_PROTECTED_DOMAINS: Dict[str, str] = dict(_BRAND_BUNDLE.get("protected_domains", {}))  # type: ignore[arg-type]

_LOGIN_TERMS_RE = re.compile(
    r"\b(?:sign\s+in|log\s*in|password|username|enter\s+(?:your\s+)?(?:pin|otp|code)|verify\s+your\s+account|recover\s+wallet)\b",
    re.IGNORECASE,
)
_PAYMENT_TERMS_RE = re.compile(
    r"\b(?:card\s+number|cvv|security\s+code|expir(?:y|ation)\s+date|pay\s+now|billing\s+address|gift\s+card\s+code|send\s+usdt)\b",
    re.IGNORECASE,
)


class LogoMatcherBackend(ABC):
    """Pluggable visual logo matcher seam (compatible with future Phishpedia/PhishIntention models)."""

    name: str = "base_logo_matcher"

    @abstractmethod
    def match_brand(self, image: Optional[Image.Image], ocr_text: str) -> Optional[Tuple[str, str, float]]:
        """Return (official_domain, brand_display_name, confidence) if a protected brand is identified."""
        pass


class DefaultOCRCueLogoMatcher(LogoMatcherBackend):
    """Zero-download CPU baseline matching protected brand references extracted from screenshot OCR."""

    name = "ocr_brand_cue_matcher"

    def match_brand(self, image: Optional[Image.Image], ocr_text: str) -> Optional[Tuple[str, str, float]]:
        lower = (ocr_text or "").lower()
        if not lower:
            return None
        for official_dom, display_name in _PROTECTED_DOMAINS.items():
            brand_tok = official_dom.split(".")[0].lower()
            if len(brand_tok) >= 4 and re.search(rf"\b{re.escape(brand_tok)}\b", lower):
                return (official_dom, display_name, 0.8)
        return None


def count_input_like_rectangles(image: Image.Image) -> int:
    """Detect rectangular UI form-input boxes offline via OpenCV Canny edge + contour approximation."""
    gray = cv2.cvtColor(np.array(image.convert("RGB")), cv2.COLOR_RGB2GRAY)
    blurred = cv2.GaussianBlur(gray, (3, 3), 0)
    edges = cv2.Canny(blurred, 40, 140)
    contours, _ = cv2.findContours(edges, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    boxes: List[Tuple[int, int, int, int]] = []
    for cnt in contours:
        peri = cv2.arcLength(cnt, True)
        if peri < 120:
            continue
        approx = cv2.approxPolyDP(cnt, 0.03 * peri, True)
        if 4 <= len(approx) <= 6:
            x, y, w, h = cv2.boundingRect(approx)
            if w >= 70 and 16 <= h <= 90 and (w / max(1, h)) >= 2.2:
                # Deduplicate nearly identical overlapping edges
                if not any(abs(x - bx) < 10 and abs(y - by) < 10 for bx, by, _, _ in boxes):
                    boxes.append((x, y, w, h))
    return len(boxes)


class VisualPhishingDetector(BaseDetector):
    """Fuses screenshot OCR, visual input-box geometry, and brand-vs-URL checks strictly offline."""

    name = "visual_phishing_detector"
    version = "1.0.0"
    supported_inputs = {InputType.IMAGE, InputType.QR}

    def __init__(self, logo_matcher: Optional[LogoMatcherBackend] = None) -> None:
        self.logo_matcher = logo_matcher or DefaultOCRCueLogoMatcher()

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        text = context.normalized_text or context.raw_text or ""
        image_bytes = context.metadata.get("image_bytes")
        artifacts = context.metadata.get("image_artifacts")

        pil_image: Optional[Image.Image] = None
        if isinstance(image_bytes, (bytes, bytearray)) and image_bytes:
            pil_image = Image.open(io.BytesIO(bytes(image_bytes))).convert("RGB")

        input_boxes = count_input_like_rectangles(pil_image) if pil_image is not None else 0
        qr_payloads = list(getattr(artifacts, "qr_payloads", []) or [])
        all_urls = list(dict.fromkeys([*context.extracted_urls, *[q for q in qr_payloads if "://" in q or q.lower().startswith("www.")]]))

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        matched_brand = self.logo_matcher.match_brand(pil_image, text)
        mismatched_urls: List[str] = []
        if matched_brand and all_urls:
            official_dom, brand_name, _conf = matched_brand
            for u in all_urls:
                parsed = normalize_and_parse_url(u)
                if parsed.registrable_domain and parsed.registrable_domain != official_dom:
                    mismatched_urls.append(parsed.unicode_host or parsed.registrable_domain)

            if mismatched_urls:
                indicators.append(
                    Indicator(
                        id="visual_brand_domain_mismatch",
                        detector=self.name,
                        category=ScamCategory.IMPERSONATION,
                        severity=Severity.CRITICAL,
                        weight=0.80,
                        title=f"Visual {brand_name} branding paired with unofficial link",
                        explanation=(
                            f"The image displays '{brand_name}' branding while embedded links/QRs point to '{mismatched_urls[0]}' rather than official '{official_dom}'."
                        ),
                        recommended_action=f"Do not enter credentials; type '{official_dom}' manually in your browser.",
                        correlation_group="brand_impersonation",
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id="visual_brand_domain_mismatch",
                        snippet=f"Brand={brand_name}; URL={mismatched_urls[0]}"[:200],
                        description="Visual brand impersonation vs extracted domain mismatch.",
                    )
                )

        login_m = _LOGIN_TERMS_RE.search(text)
        if login_m and (input_boxes >= 1 or mismatched_urls):
            indicators.append(
                Indicator(
                    id="visual_fake_login_form",
                    detector=self.name,
                    category=ScamCategory.PHISHING,
                    severity=Severity.HIGH if (mismatched_urls or input_boxes >= 2) else Severity.MEDIUM,
                    weight=0.66 if mismatched_urls else 0.48,
                    title="Screenshot depicts a credential/login prompt with risk cues",
                    explanation=(
                        f"Detected login/credential phrasing ('{login_m.group(0)}') alongside {input_boxes} form input box(es)."
                    ),
                    recommended_action="Confirm the browser address bar domain directly before typing passwords or OTP codes.",
                    correlation_group="credential_harvest",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="visual_fake_login_form",
                    snippet=f"boxes={input_boxes}, text='{login_m.group(0)}'",
                    description="Visual UI input-box & login-text fusion.",
                )
            )

        pay_m = _PAYMENT_TERMS_RE.search(text)
        if pay_m and (input_boxes >= 1 or mismatched_urls or qr_payloads):
            indicators.append(
                Indicator(
                    id="visual_fake_payment_page",
                    detector=self.name,
                    category=ScamCategory.FINANCIAL_FRAUD,
                    severity=Severity.HIGH,
                    weight=0.64,
                    title="Screenshot depicts payment/card entry prompt with scam context",
                    explanation=(
                        f"Detected payment/card wording ('{pay_m.group(0)}') paired with {input_boxes} UI box(es) or untrusted links."
                    ),
                    recommended_action="Do not enter card numbers, CVV, or gift card codes unless you opened the official site directly.",
                    correlation_group="irreversible_payment",
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id="visual_fake_payment_page",
                    snippet=f"boxes={input_boxes}, text='{pay_m.group(0)}'",
                    description="Visual payment page fusion.",
                )
            )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )

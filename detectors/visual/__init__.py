"""Visual phishing form/payment layout & brand-impersonation fusion analyzer."""

from openscamdefense.detectors.visual.analyzer import (
    DefaultOCRCueLogoMatcher,
    LogoMatcherBackend,
    VisualPhishingDetector,
    count_input_like_rectangles,
)

__all__ = [
    "DefaultOCRCueLogoMatcher",
    "LogoMatcherBackend",
    "VisualPhishingDetector",
    "count_input_like_rectangles",
]

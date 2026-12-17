"""Offline QR code extractor and screenshot/image security analyzer."""

from __future__ import annotations

import importlib.util
import io
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image, ImageOps

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.core.security import refang_url
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

MAX_IMAGE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_IMAGE_PIXELS = 4096 * 4096

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

_logger = logging.getLogger(__name__)

_PAYMENT_URI_PREFIXES = ("bitcoin:", "ethereum:", "solana:", "upi://", "litecoin:")


class ImageValidationError(ValueError):
    """Raised when an uploaded image fails magic-byte, size, or dimension checks."""


@dataclass
class ImageInspectionArtifacts:
    """Offline artifacts extracted from a validated image prior to text/URL fusion."""

    format_name: str
    width: int
    height: int
    qr_payloads: List[str] = field(default_factory=list)
    ocr_text: str = ""
    ocr_backend_name: str = "none"
    warnings: List[str] = field(default_factory=list)


class OCRBackend(ABC):
    """Pluggable local OCR backend abstraction."""

    name: str = "base_ocr"

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if local OCR dependencies are installed."""

    @abstractmethod
    def extract_text(self, image: Image.Image) -> str:
        """Extract text from a validated PIL Image locally."""


class RapidOCRBackend(OCRBackend):
    """Local CPU-only ONNX OCR using rapidocr-onnxruntime (no external Tesseract binary)."""

    name = "rapidocr_onnxruntime"
    _engine = None

    def is_available(self) -> bool:
        return importlib.util.find_spec("rapidocr_onnxruntime") is not None

    def extract_text(self, image: Image.Image) -> str:
        if RapidOCRBackend._engine is None:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore[import-not-found]

            RapidOCRBackend._engine = RapidOCR()
        rgb = np.array(image.convert("RGB"))
        result, _ = RapidOCRBackend._engine(rgb)
        if not result:
            return ""
        lines = [str(item[1]).strip() for item in result if len(item) >= 2 and str(item[1]).strip()]
        return "\n".join(lines)


class TesseractOCRBackend(OCRBackend):
    name = "pytesseract"

    def is_available(self) -> bool:
        return importlib.util.find_spec("pytesseract") is not None

    def extract_text(self, image: Image.Image) -> str:
        import pytesseract  # type: ignore[import-not-found]

        return pytesseract.image_to_string(image) or ""


class EasyOCRBackend(OCRBackend):
    name = "easyocr"

    def is_available(self) -> bool:
        return importlib.util.find_spec("easyocr") is not None

    def extract_text(self, image: Image.Image) -> str:
        import easyocr  # type: ignore[import-not-found]

        reader = easyocr.Reader(["en"], gpu=False, verbose=False)
        results = reader.readtext(np.array(image.convert("RGB")), detail=0)
        return "\n".join(str(r) for r in results)


class CallableOCRBackend(OCRBackend):
    """Testing/integration adapter wrapping a caller-provided OCR callable."""

    name = "callable_ocr"

    def __init__(self, fn: Callable[[Image.Image], str], name: str = "callable_ocr") -> None:
        self._fn = fn
        self.name = name

    def is_available(self) -> bool:
        return True

    def extract_text(self, image: Image.Image) -> str:
        return self._fn(image) or ""


class UnavailableOCRBackend(OCRBackend):
    """Explicit no-op backend reporting honestly when OCR is not installed."""

    name = "unavailable"

    def is_available(self) -> bool:
        return False

    def extract_text(self, image: Image.Image) -> str:
        return ""


def get_default_ocr_backend() -> OCRBackend:
    for backend in (RapidOCRBackend(), TesseractOCRBackend(), EasyOCRBackend()):
        if backend.is_available():
            return backend
    return UnavailableOCRBackend()


def _detect_magic_format(data: bytes) -> Optional[str]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def validate_image_bytes(image_bytes: bytes) -> Tuple[Image.Image, str]:
    """Enforce magic-byte, byte-size, and dimension safety limits on untrusted images."""
    if not image_bytes:
        raise ImageValidationError("Image payload is empty.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ImageValidationError(
            f"Image exceeds maximum allowed size of {MAX_IMAGE_BYTES // (1024 * 1024)} MB."
        )
    magic_fmt = _detect_magic_format(image_bytes)
    if not magic_fmt:
        raise ImageValidationError("Unsupported image format. Only PNG, JPEG, and WEBP are allowed.")

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            img.verify()
        with Image.open(io.BytesIO(image_bytes)) as img:
            if img.width > 4096 or img.height > 4096 or (img.width * img.height) > MAX_IMAGE_PIXELS:
                raise ImageValidationError("Image dimensions exceed 4096x4096 safety cap.")
            safe_copy = ImageOps.exif_transpose(img).convert("RGB")
            return safe_copy, magic_fmt
    except ImageValidationError:
        raise
    except Exception as exc:
        raise ImageValidationError(f"Corrupt or unsafe image file: {type(exc).__name__}") from exc


def decode_qr_codes_offline(image: Image.Image) -> List[str]:
    """Decode QR payloads locally using OpenCV without touching external services."""
    rgb = np.array(image.convert("RGB"))
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()
    found: List[str] = []

    def _collect(mat: np.ndarray) -> None:
        try:
            ok, decoded_list, _, _ = detector.detectAndDecodeMulti(mat)
            if ok and decoded_list:
                for item in decoded_list:
                    cleaned = (item or "").strip()
                    if cleaned and cleaned not in found:
                        found.append(cleaned)
        except cv2.error as exc:
            _logger.debug("OpenCV detectAndDecodeMulti skipped: %s", exc)
        if not found:
            val, _, _ = detector.detectAndDecode(mat)
            cleaned = (val or "").strip()
            if cleaned and cleaned not in found:
                found.append(cleaned)

    _collect(bgr)
    if not found:
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_LINEAR)
        _collect(upscaled)
    if not found:
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
        blurred = cv2.GaussianBlur(thresh, (3, 3), 0)
        _collect(blurred)
    if not found:
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        downscaled = cv2.resize(gray, (220, 220), interpolation=cv2.INTER_AREA)
        _collect(downscaled)
    return found


def inspect_image_offline(
    image_bytes: bytes,
    ocr_backend: Optional[OCRBackend] = None,
) -> ImageInspectionArtifacts:
    """Validate an image, extract QR payloads via OpenCV, and run local OCR if available."""
    image, fmt = validate_image_bytes(image_bytes)
    qr_payloads = decode_qr_codes_offline(image)

    backend = ocr_backend or get_default_ocr_backend()
    warnings: List[str] = []
    ocr_text = ""

    if backend.is_available():
        try:
            ocr_text = backend.extract_text(image).strip()
        except Exception as exc:
            warnings.append(f"Local OCR backend '{backend.name}' failed: {type(exc).__name__}")
    else:
        warnings.append(
            "Local OCR (pytesseract/easyocr) is not installed; screenshot text was not extracted, "
            "though QR codes were still scanned offline."
        )

    return ImageInspectionArtifacts(
        format_name=fmt,
        width=image.width,
        height=image.height,
        qr_payloads=qr_payloads,
        ocr_text=ocr_text,
        ocr_backend_name=backend.name,
        warnings=warnings,
    )


class QRAndImageDetector(BaseDetector):
    """Analyzes decoded QR payloads and screenshot OCR warnings."""

    name = "qr_and_image_detector"
    version = "1.0.0"
    supported_inputs = {InputType.IMAGE, InputType.QR}

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        artifacts: Optional[ImageInspectionArtifacts] = context.metadata.get("image_artifacts")  # type: ignore[assignment]
        if artifacts is None:
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        for payload in artifacts.qr_payloads:
            payload_l = payload.lower()
            if payload_l.startswith(_PAYMENT_URI_PREFIXES):
                indicators.append(
                    Indicator(
                        id="qr_payment_uri_detected",
                        detector=self.name,
                        category=ScamCategory.CRYPTO_FRAUD if "upi" not in payload_l else ScamCategory.FINANCIAL_FRAUD,
                        severity=Severity.HIGH,
                        weight=0.62,
                        title="QR code encodes a direct payment or crypto transfer request",
                        explanation=(
                            "Scanning this QR code initiates a direct cryptocurrency or instant payment transfer, "
                            "which is irreversible once confirmed."
                        ),
                        recommended_action="Verify the recipient and exact amount independently before approving any QR payment.",
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id="qr_payment_uri_detected",
                        snippet=payload[:240],
                        description="Payment URI decoded from QR code.",
                    )
                )
            elif "://" in payload or payload_l.startswith("www."):
                refanged = refang_url(payload)
                indicators.append(
                    Indicator(
                        id="qr_url_extracted",
                        detector=self.name,
                        category=ScamCategory.SUSPICIOUS_URL,
                        severity=Severity.LOW,
                        weight=0.12,
                        title="QR code contains an embedded web link",
                        explanation=(
                            "QR codes hide the destination URL until scanned; the extracted link has been inspected offline."
                        ),
                        recommended_action="Always preview the full domain before opening links from QR codes.",
                    )
                )
                evidence.append(
                    EvidenceItem(
                        detector=self.name,
                        indicator_id="qr_url_extracted",
                        snippet=refanged[:240],
                        description="URL decoded offline from QR code.",
                    )
                )

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
            warnings=list(artifacts.warnings),
            metadata={
                "image_format": artifacts.format_name,
                "dimensions": f"{artifacts.width}x{artifacts.height}",
                "qr_count": str(len(artifacts.qr_payloads)),
                "ocr_backend": artifacts.ocr_backend_name,
            },
        )

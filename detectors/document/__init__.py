"""Isolated, zero-execution PDF, DOCX, and XLSX document fraud parsers and analyzer."""

from openscamdefense.detectors.document.analyzer import (
    DocumentAnalysisResult,
    DocumentFraudDetector,
)
from openscamdefense.detectors.document.parsers import (
    DocumentPageText,
    DocumentValidationError,
    MAX_COMPRESSION_RATIO,
    MAX_DECOMPRESSED_BYTES,
    MAX_DOCUMENT_BYTES,
    MAX_PAGES,
    ParsedDocumentArtifacts,
    parse_document_offline,
)

__all__ = [
    "DocumentAnalysisResult",
    "DocumentFraudDetector",
    "DocumentPageText",
    "DocumentValidationError",
    "MAX_COMPRESSION_RATIO",
    "MAX_DECOMPRESSED_BYTES",
    "MAX_DOCUMENT_BYTES",
    "MAX_PAGES",
    "ParsedDocumentArtifacts",
    "parse_document_offline",
]

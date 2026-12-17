"""Zero-execution offline PDF, DOCX, and XLSX parsers with strict XXE and zip-bomb bounds."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET  # nosec B405 - DOCTYPE/ENTITY explicitly rejected before parsing
import zipfile
import zlib
from typing import Dict, List
from PIL import Image
from pydantic import BaseModel, Field

from openscamdefense.core.security import extract_urls_safely
from openscamdefense.detectors.qr_and_image import decode_qr_codes_offline, validate_image_bytes

MAX_DOCUMENT_BYTES = 15 * 1024 * 1024  # 15 MB
MAX_DECOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MB total extracted XML/stream cap
MAX_COMPRESSION_RATIO = 50.0  # Defend against zip/deflate bombs
MAX_PAGES = 100

_XML_FORBIDDEN_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{1,2048})\)")
_PDF_LIT_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", re.DOTALL)
_PDF_TJ_ARRAY_RE = re.compile(rb"\[(.*?)\]\s*TJ", re.DOTALL)
_PDF_META_RE = {
    "author": re.compile(rb"/Author\s*\(([^)]{1,200})\)"),
    "creator": re.compile(rb"/Creator\s*\(([^)]{1,200})\)"),
    "producer": re.compile(rb"/Producer\s*\(([^)]{1,200})\)"),
}


class DocumentValidationError(ValueError):
    """Raised when a document violates format, size, zip-bomb, or XXE guards."""


class DocumentPageText(BaseModel):
    page_number: int
    label: str
    text: str


class ParsedDocumentArtifacts(BaseModel):
    """Untrusted structural artifacts extracted from a document without executing scripts/macros."""

    format_name: str
    pages: List[DocumentPageText] = Field(default_factory=list)
    full_text: str = ""
    extracted_urls: List[str] = Field(default_factory=list)
    qr_payloads: List[str] = Field(default_factory=list)
    hidden_text_snippets: List[str] = Field(default_factory=list)
    metadata: Dict[str, str] = Field(default_factory=dict)
    has_macros: bool = False
    macro_indicators: List[str] = Field(default_factory=list)
    embedded_attachments: List[str] = Field(default_factory=list)
    active_script_flags: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _safe_xml_fromstring(xml_bytes: bytes) -> ET.Element:
    if _XML_FORBIDDEN_DECL_RE.search(xml_bytes[:8192]):
        raise DocumentValidationError("XML DOCTYPE/ENTITY declarations are forbidden (XXE defense).")
    if len(xml_bytes) > MAX_DECOMPRESSED_BYTES:
        raise DocumentValidationError("XML entry exceeds decompression limit.")
    return ET.fromstring(xml_bytes)  # nosec B314 - DTD/ENTITY rejected above


def _decode_pdf_literal(raw: bytes) -> str:
    txt = raw.replace(rb"\(", b"(").replace(rb"\)", b")").replace(rb"\\", b"\\")
    return txt.decode("latin-1", errors="ignore").strip()


def _extract_pdf_text_ops(stream_bytes: bytes, hidden_out: List[str]) -> str:
    parts: List[str] = []
    for m in _PDF_LIT_RE.finditer(stream_bytes):
        val = _decode_pdf_literal(m.group(1))
        if val:
            parts.append(val)
    for m in _PDF_TJ_ARRAY_RE.finditer(stream_bytes):
        inner = m.group(1)
        chunks = re.findall(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)", inner)
        joined = "".join(_decode_pdf_literal(c) for c in chunks)
        if joined.strip():
            parts.append(joined.strip())
    if re.search(rb"\b3\s+Tr\b", stream_bytes) and parts:
        hidden_out.append("PDF invisible text rendering mode (3 Tr) detected.")
    return "\n".join(parts)


def _parse_pdf_offline(doc_bytes: bytes) -> ParsedDocumentArtifacts:
    if not doc_bytes.startswith(b"%PDF-"):
        raise DocumentValidationError("Invalid PDF magic bytes.")

    warnings: List[str] = []
    hidden_snippets: List[str] = []
    active_flags: List[str] = []
    metadata: Dict[str, str] = {}
    urls: List[str] = []
    pages: List[DocumentPageText] = []

    # Dangerous PDF structural action tokens (never executed)
    for tok, desc in (
        (rb"/JavaScript\b", "/JavaScript action dictionary"),
        (rb"/JS\b", "/JS script reference"),
        (rb"/OpenAction\b", "/OpenAction auto-trigger"),
        (rb"/Launch\b", "/Launch external command action"),
        (rb"/EmbeddedFile\b", "/EmbeddedFile attachment stream"),
    ):
        if re.search(tok, doc_bytes):
            active_flags.append(desc)

    for key, pat in _PDF_META_RE.items():
        m = pat.search(doc_bytes[:128_000])
        if m:
            metadata[key] = _decode_pdf_literal(m.group(1))[:160]

    for m in _PDF_URI_RE.finditer(doc_bytes):
        uri = _decode_pdf_literal(m.group(1))
        if uri and uri not in urls:
            urls.append(uri)

    # Scan raw and Flate-compressed PDF streams with strict output cap
    stream_texts: List[str] = []
    total_decomp = 0
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", doc_bytes, re.DOTALL):
        payload = m.group(1)
        header_ctx = doc_bytes[max(0, m.start() - 180) : m.start()]
        candidate = payload
        if b"/FlateDecode" in header_ctx:
            try:
                decomp = zlib.decompressobj()
                remain = max(1, MAX_DECOMPRESSED_BYTES - total_decomp)
                candidate = decomp.decompress(payload, remain + 1)
                if len(candidate) > remain:
                    raise DocumentValidationError("PDF decompressed stream exceeds safety cap.")
                total_decomp += len(candidate)
            except zlib.error:
                warnings.append("One compressed PDF stream could not be inflated cleanly.")
                continue
        txt = _extract_pdf_text_ops(candidate, hidden_snippets)
        if txt:
            stream_texts.append(txt)
        for u in _PDF_URI_RE.finditer(candidate):
            uri = _decode_pdf_literal(u.group(1))
            if uri and uri not in urls:
                urls.append(uri)

    # Also inspect uncompressed literal ops outside stream tags cleanly if no stream hits
    if not stream_texts:
        raw_txt = _extract_pdf_text_ops(doc_bytes, hidden_snippets)
        if raw_txt:
            stream_texts.append(raw_txt)

    if stream_texts:
        for idx, blk in enumerate(stream_texts[:MAX_PAGES], start=1):
            pages.append(DocumentPageText(page_number=idx, label=f"PDF Stream {idx}", text=blk[:20_000]))

    full_text = "\n".join(p.text for p in pages)[:49_000]
    for u in extract_urls_safely(full_text):
        if u not in urls:
            urls.append(u)

    return ParsedDocumentArtifacts(
        format_name="PDF",
        pages=pages,
        full_text=full_text,
        extracted_urls=urls[:30],
        hidden_text_snippets=hidden_snippets[:10],
        metadata=metadata,
        embedded_attachments=["/EmbeddedFile"] if "/EmbeddedFile attachment stream" in active_flags else [],
        active_script_flags=active_flags,
        warnings=warnings,
    )


def _open_zip_bounded(doc_bytes: bytes) -> zipfile.ZipFile:
    if not doc_bytes.startswith(b"PK"):
        raise DocumentValidationError("Invalid OOXML ZIP signature.")
    try:
        zf = zipfile.ZipFile(io.BytesIO(doc_bytes))
    except zipfile.BadZipFile as exc:
        raise DocumentValidationError("Corrupt OOXML archive.") from exc

    total_uncompressed = 0
    for info in zf.infolist():
        if info.file_size > MAX_DECOMPRESSED_BYTES:
            raise DocumentValidationError(f"Archive entry '{info.filename}' exceeds size limit.")
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_DECOMPRESSED_BYTES:
            raise DocumentValidationError("Total uncompressed document size exceeds 20 MB cap.")
        comp = max(1, info.compress_size)
        if info.file_size / comp > MAX_COMPRESSION_RATIO and info.file_size > 100_000:
            raise DocumentValidationError(f"Suspicious zip compression ratio in '{info.filename}'.")
    return zf


def _parse_ooxml_metadata(zf: zipfile.ZipFile) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    if "docProps/core.xml" in zf.namelist():
        root = _safe_xml_fromstring(zf.read("docProps/core.xml"))
        for elem in root.iter():
            tag = elem.tag.split("}")[-1].lower()
            if tag in {"creator", "lastmodifiedby", "title", "company", "description"} and elem.text:
                metadata[tag] = elem.text.strip()[:160]
    return metadata


def _scan_zip_media_qrs(zf: zipfile.ZipFile, prefix: str) -> List[str]:
    qrs: List[str] = []
    for name in zf.namelist():
        if name.startswith(prefix) and name.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".webp")):
            img_bytes = zf.read(name)
            try:
                img, _ = validate_image_bytes(img_bytes)
                for payload in decode_qr_codes_offline(img):
                    if payload not in qrs:
                        qrs.append(payload)
            except ValueError:
                continue
    return qrs


def _extract_rels_urls(zf: zipfile.ZipFile, rels_prefix: str) -> List[str]:
    urls: List[str] = []
    for name in zf.namelist():
        if name.startswith(rels_prefix) and name.endswith(".rels"):
            root = _safe_xml_fromstring(zf.read(name))
            for rel in root.iter():
                if rel.tag.endswith("Relationship") and rel.attrib.get("TargetMode") == "External":
                    target = (rel.attrib.get("Target") or "").strip()
                    if target and target not in urls:
                        urls.append(target)
    return urls


def _parse_docx_offline(doc_bytes: bytes) -> ParsedDocumentArtifacts:
    with _open_zip_bounded(doc_bytes) as zf:
        names = set(zf.namelist())
        if "word/document.xml" not in names:
            raise DocumentValidationError("Missing word/document.xml inside DOCX archive.")

        pages: List[DocumentPageText] = []
        hidden_snippets: List[str] = []
        xml_targets = [n for n in sorted(names) if n == "word/document.xml" or n.startswith(("word/header", "word/footer")) and n.endswith(".xml")]

        for idx, xml_name in enumerate(xml_targets[:MAX_PAGES], start=1):
            root = _safe_xml_fromstring(zf.read(xml_name))
            runs_text: List[str] = []
            for run in root.iter():
                if run.tag.endswith("}r"):
                    is_vanished = any(el.tag.endswith("}vanish") for el in run.iter())
                    t_chunks = [el.text for el in run.iter() if el.tag.endswith("}t") and el.text]
                    joined = "".join(t_chunks)
                    if joined:
                        runs_text.append(joined)
                        if is_vanished:
                            hidden_snippets.append(joined[:160])
            part_text = " ".join(runs_text).strip()
            if part_text:
                pages.append(DocumentPageText(page_number=idx, label=xml_name, text=part_text[:25_000]))

        full_text = "\n".join(p.text for p in pages)[:49_000]
        urls = _extract_rels_urls(zf, "word/_rels/")
        for u in extract_urls_safely(full_text):
            if u not in urls:
                urls.append(u)

        macro_indicators = [n for n in sorted(names) if "vbaproject.bin" in n.lower()]
        embeddings = [n for n in sorted(names) if n.startswith("word/embeddings/")]
        qrs = _scan_zip_media_qrs(zf, "word/media/")
        metadata = _parse_ooxml_metadata(zf)

    return ParsedDocumentArtifacts(
        format_name="DOCX",
        pages=pages,
        full_text=full_text,
        extracted_urls=urls[:30],
        qr_payloads=qrs[:15],
        hidden_text_snippets=hidden_snippets[:10],
        metadata=metadata,
        has_macros=bool(macro_indicators),
        macro_indicators=macro_indicators,
        embedded_attachments=embeddings[:15],
    )


def _parse_xlsx_offline(doc_bytes: bytes) -> ParsedDocumentArtifacts:
    with _open_zip_bounded(doc_bytes) as zf:
        names = set(zf.namelist())
        if "xl/workbook.xml" not in names:
            raise DocumentValidationError("Missing xl/workbook.xml inside XLSX archive.")

        hidden_snippets: List[str] = []
        wb_root = _safe_xml_fromstring(zf.read("xl/workbook.xml"))
        for el in wb_root.iter():
            if el.tag.endswith("}sheet") and el.attrib.get("state") in {"hidden", "veryHidden"}:
                hidden_snippets.append(
                    f"Hidden worksheet '{el.attrib.get('name', 'unnamed')}' (state={el.attrib.get('state')})"
                )

        shared_strings: List[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = _safe_xml_fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.iter():
                if si.tag.endswith("}si"):
                    t_chunks = [el.text for el in si.iter() if el.tag.endswith("}t") and el.text]
                    shared_strings.append("".join(t_chunks))

        pages: List[DocumentPageText] = []
        sheets = [n for n in sorted(names) if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
        for idx, sname in enumerate(sheets[:MAX_PAGES], start=1):
            s_root = _safe_xml_fromstring(zf.read(sname))
            cell_vals: List[str] = []
            for cell in s_root.iter():
                if cell.tag.endswith("}c"):
                    ctype = cell.attrib.get("t", "")
                    v_el = next((el for el in cell if el.tag.endswith("}v")), None)
                    is_el = next((el for el in cell if el.tag.endswith("}is")), None)
                    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
                        s_idx = int(v_el.text)
                        if 0 <= s_idx < len(shared_strings):
                            cell_vals.append(shared_strings[s_idx])
                    elif is_el is not None:
                        t_chunks = [el.text for el in is_el.iter() if el.tag.endswith("}t") and el.text]
                        if t_chunks:
                            cell_vals.append("".join(t_chunks))
                    elif v_el is not None and v_el.text:
                        cell_vals.append(v_el.text)
            sheet_txt = " | ".join(cell_vals).strip()
            if sheet_txt:
                pages.append(DocumentPageText(page_number=idx, label=sname, text=sheet_txt[:25_000]))

        full_text = "\n".join(p.text for p in pages)[:49_000]
        urls = _extract_rels_urls(zf, "xl/")
        for u in extract_urls_safely(full_text):
            if u not in urls:
                urls.append(u)

        macro_indicators = [n for n in sorted(names) if "vbaproject.bin" in n.lower()]
        embeddings = [n for n in sorted(names) if n.startswith("xl/embeddings/")]
        qrs = _scan_zip_media_qrs(zf, "xl/media/")
        metadata = _parse_ooxml_metadata(zf)

    return ParsedDocumentArtifacts(
        format_name="XLSX",
        pages=pages,
        full_text=full_text,
        extracted_urls=urls[:30],
        qr_payloads=qrs[:15],
        hidden_text_snippets=hidden_snippets[:10],
        metadata=metadata,
        has_macros=bool(macro_indicators),
        macro_indicators=macro_indicators,
        embedded_attachments=embeddings[:15],
    )


def parse_document_offline(doc_bytes: bytes, filename: str = "document") -> ParsedDocumentArtifacts:
    """Safely parse PDF, DOCX, or XLSX bytes with zip-bomb and XXE protections."""
    if not doc_bytes or len(doc_bytes) > MAX_DOCUMENT_BYTES:
        raise DocumentValidationError("Document must be non-empty and <= 15 MB.")

    if doc_bytes.startswith(b"%PDF-"):
        return _parse_pdf_offline(doc_bytes)

    if doc_bytes.startswith(b"PK"):
        with _open_zip_bounded(doc_bytes) as zf:
            names = set(zf.namelist())
        if "word/document.xml" in names or filename.lower().endswith((".docx", ".docm")):
            return _parse_docx_offline(doc_bytes)
        if "xl/workbook.xml" in names or filename.lower().endswith((".xlsx", ".xlsm")):
            return _parse_xlsx_offline(doc_bytes)
        raise DocumentValidationError("Unsupported ZIP-based archive (only DOCX and XLSX are supported).")

    raise DocumentValidationError(
        "Unsupported document format. Supported offline formats: PDF, DOCX, XLSX."
    )

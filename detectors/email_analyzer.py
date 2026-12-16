"""Offline RFC 5322 / .eml email parser and phishing detector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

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

MAX_EMAIL_BYTES = 2 * 1024 * 1024  # 2 MB cap

_DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".ps1", ".iso", ".img", ".lnk",
    ".hta", ".chm", ".apk", ".xlsm", ".docm", ".pptm",
}

_PROTECTED_BRAND_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de"),
    "google": ("google.com", "accounts.google.com"),
    "chase": ("chase.com", "jpmorganchase.com"),
    "bank of america": ("bankofamerica.com",),
    "wells fargo": ("wellsfargo.com",),
    "usps": ("usps.com",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "irs": ("irs.gov",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
}


@dataclass
class ParsedEmail:
    """Structured offline representation of an RFC 5322 email."""

    subject: str = ""
    from_display: str = ""
    from_addr: str = ""
    reply_to_addr: str = ""
    return_path_addr: str = ""
    auth_results: str = ""
    plain_text: str = ""
    html_text: str = ""
    links: List[Tuple[str, str]] = field(default_factory=list)  # (anchor_text, href)
    form_actions: List[str] = field(default_factory=list)
    attachments: List[Tuple[str, str]] = field(default_factory=list)  # (filename, content_type)
    combined_body_text: str = ""
    extracted_urls: List[str] = field(default_factory=list)


class _SafeHTMLAnchorExtractor(HTMLParser):
    """Extracts visible text, <a href>, and <form action> without executing anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text_parts: List[str] = []
        self.links: List[Tuple[str, str]] = []
        self.form_actions: List[str] = []
        self._in_anchor = False
        self._current_href: Optional[str] = None
        self._current_anchor_text: List[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l in {"script", "style"}:
            self._skip_depth += 1
            return
        if tag_l == "a":
            self._in_anchor = True
            self._current_href = attr_map.get("href", "").strip()
            self._current_anchor_text = []
        elif tag_l == "form":
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_l == "a" and self._in_anchor:
            anchor_label = " ".join("".join(self._current_anchor_text).split())
            if self._current_href:
                self.links.append((anchor_label, self._current_href))
            self._in_anchor = False
            self._current_href = None
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if data.strip():
            self.text_parts.append(data.strip())
        if self._in_anchor:
            self._current_anchor_text.append(data)


def _domain_of_email(addr: str) -> str:
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().rstrip(">")


def _registrable(domain: str) -> str:
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-1] in {"uk", "au", "jp", "nz", "za"} and parts[-2] in {"co", "com", "gov", "org", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def parse_email_offline(raw_email: str | bytes) -> ParsedEmail:
    """Parse RFC 5322 email text or bytes strictly offline without external fetches."""
    if isinstance(raw_email, bytes):
        if len(raw_email) > MAX_EMAIL_BYTES:
            raise ValueError(f"Email payload exceeds {MAX_EMAIL_BYTES} bytes limit.")
        msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    else:
        if len(raw_email.encode("utf-8", errors="ignore")) > MAX_EMAIL_BYTES:
            raise ValueError(f"Email payload exceeds {MAX_EMAIL_BYTES} bytes limit.")
        msg = Parser(policy=policy.default).parsestr(raw_email)

    subject = str(msg.get("Subject", "") or "")
    from_display, from_addr = parseaddr(str(msg.get("From", "") or ""))
    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "") or ""))
    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "") or ""))
    auth_results = " ; ".join(str(v) for v in msg.get_all("Authentication-Results", []))

    plain_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Tuple[str, str]] = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "application/octet-stream").lower()

        if filename or disp == "attachment":
            attachments.append((filename or "unnamed_attachment", ctype))
            continue

        try:
            payload = part.get_content()
        except Exception:
            raw_bytes = part.get_payload(decode=True) or b""
            payload = raw_bytes.decode("utf-8", errors="replace")

        if not isinstance(payload, str):
            continue

        if ctype == "text/html":
            html_parts.append(payload)
        elif ctype.startswith("text/"):
            plain_parts.append(payload)

    plain_text = "\n".join(plain_parts).strip()
    html_raw = "\n".join(html_parts).strip()

    extractor = _SafeHTMLAnchorExtractor()
    if html_raw:
        extractor.feed(html_raw)
        extractor.close()

    html_visible = " ".join(extractor.text_parts)
    combined_body = "\n".join(p for p in [subject, plain_text, html_visible] if p).strip()

    urls: List[str] = []
    seen: Set[str] = set()
    for _, href in extractor.links:
        cleaned = refang_url(href)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    for action in extractor.form_actions:
        cleaned = refang_url(action)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)

    return ParsedEmail(
        subject=subject,
        from_display=from_display,
        from_addr=from_addr.lower(),
        reply_to_addr=reply_to_addr.lower(),
        return_path_addr=return_path_addr.lower(),
        auth_results=auth_results,
        plain_text=plain_text,
        html_text=html_visible,
        links=extractor.links,
        form_actions=extractor.form_actions,
        attachments=attachments,
        combined_body_text=combined_body,
        extracted_urls=urls,
    )


class EmailDetector(BaseDetector):
    """Inspects email headers, authentication failures, HTML link mismatches, and attachments."""

    name = "email_analyzer"
    version = "1.0.0"
    supported_inputs = {InputType.EMAIL}

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        parsed_email: Optional[ParsedEmail] = context.metadata.get("parsed_email")  # type: ignore[assignment]
        if parsed_email is None:
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []

        def _add(
            ind_id: str,
            cat: ScamCategory,
            sev: Severity,
            weight: float,
            title: str,
            explanation: str,
            action: str,
            snippet: str,
        ) -> None:
            indicators.append(
                Indicator(
                    id=ind_id,
                    detector=self.name,
                    category=cat,
                    severity=sev,
                    weight=weight,
                    title=title,
                    explanation=explanation,
                    recommended_action=action,
                )
            )
            evidence.append(
                EvidenceItem(
                    detector=self.name,
                    indicator_id=ind_id,
                    snippet=snippet[:240],
                    description=title,
                )
            )

        from_dom = _domain_of_email(parsed_email.from_addr)
        reply_dom = _domain_of_email(parsed_email.reply_to_addr)
        return_dom = _domain_of_email(parsed_email.return_path_addr)

        # 1. From vs Reply-To / Return-Path mismatch
        if from_dom and reply_dom and _registrable(from_dom) != _registrable(reply_dom):
            _add(
                "email_reply_to_mismatch",
                ScamCategory.IMPERSONATION,
                Severity.HIGH,
                0.62,
                "Reply-To email domain differs from sender domain",
                f"Replies go to '{parsed_email.reply_to_addr}' instead of the displayed sender domain '{from_dom}'.",
                "Do not reply directly; check the full sender address and verify through an official site.",
                f"From: {parsed_email.from_addr} | Reply-To: {parsed_email.reply_to_addr}",
            )

        if from_dom and return_dom and _registrable(from_dom) != _registrable(return_dom):
            _add(
                "email_return_path_mismatch",
                ScamCategory.IMPERSONATION,
                Severity.MEDIUM,
                0.42,
                "Return-Path domain differs from sender domain",
                f"Bounce/return address domain '{return_dom}' does not match '{from_dom}', which can indicate spoofing.",
                "Verify the sender independently before acting on requests in this email.",
                f"From: {from_dom} | Return-Path: {return_dom}",
            )

        # 2. Display-name brand spoofing
        display_l = parsed_email.from_display.lower()
        reg_from = _registrable(from_dom) if from_dom else ""
        for brand, official_domains in _PROTECTED_BRAND_KEYWORDS.items():
            if brand in display_l and reg_from and reg_from not in official_domains:
                _add(
                    "email_display_name_spoof",
                    ScamCategory.IMPERSONATION,
                    Severity.CRITICAL,
                    0.78,
                    f"Sender display name impersonates '{brand.title()}'",
                    f"Display name says '{parsed_email.from_display}', but the actual sender address is '{parsed_email.from_addr}'.",
                    f"Do not trust this email; legitimate '{brand.title()}' emails come from official domains ({', '.join(official_domains)}).",
                    f"{parsed_email.from_display} <{parsed_email.from_addr}>",
                )
                break

        # 3. SPF / DKIM / DMARC failure in Authentication-Results
        auth_l = parsed_email.auth_results.lower()
        failed_checks = []
        for proto in ("spf", "dkim", "dmarc"):
            if re.search(rf"\b{proto}=(?:fail|softfail|temperror|permerror)\b", auth_l):
                failed_checks.append(proto.upper())
        if failed_checks:
            _add(
                "email_auth_failure",
                ScamCategory.PHISHING,
                Severity.HIGH,
                0.65,
                f"Email authentication failed ({', '.join(failed_checks)})",
                "Email security headers indicate the sender failed verification checks, a strong sign of domain spoofing.",
                "Treat this email as untrusted and do not click links or open attachments.",
                parsed_email.auth_results[:200],
            )

        # 4. HTML anchor visible domain vs href domain mismatch
        for anchor_text, href in parsed_email.links:
            m = re.search(r"(?:https?://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})", anchor_text)
            if not m:
                continue
            shown_dom = _registrable(m.group(1))
            href_host = (urlparse(href if "://" in href else f"https://{href}").hostname or "").lower()
            actual_dom = _registrable(href_host)
            if shown_dom and actual_dom and shown_dom != actual_dom:
                _add(
                    "email_html_anchor_mismatch",
                    ScamCategory.PHISHING,
                    Severity.CRITICAL,
                    0.80,
                    "Disguised HTML link points to a different domain",
                    f"The visible link text shows '{shown_dom}', but clicking it goes to '{actual_dom}'.",
                    "Never click disguised email links.",
                    f"Text='{anchor_text[:60]}' -> href='{href[:120]}'",
                )
                break

        # 5. Embedded HTML credential form
        if parsed_email.form_actions:
            _add(
                "email_embedded_form",
                ScamCategory.PHISHING,
                Severity.HIGH,
                0.64,
                "Email contains an embedded HTML form",
                "Legitimate services rarely ask you to submit passwords or personal data inside an email HTML form.",
                "Never type credentials or card numbers inside an email form.",
                ", ".join(parsed_email.form_actions[:3]),
            )

        # 6. Dangerous attachment filenames (inspected statically only)
        for filename, ctype in parsed_email.attachments:
            fn_l = filename.lower()
            has_double_ext = bool(re.search(r"\.(?:pdf|doc|docx|jpg|png|txt)\.[a-z0-9]{2,4}$", fn_l))
            has_dangerous_ext = any(fn_l.endswith(ext) for ext in _DANGEROUS_EXTENSIONS)
            if has_double_ext or has_dangerous_ext:
                _add(
                    "email_dangerous_attachment",
                    ScamCategory.PHISHING,
                    Severity.CRITICAL,
                    0.82,
                    f"Potentially dangerous attachment: '{filename}'",
                    "Executable, script, disk-image, or macro-enabled email attachments are commonly used to deliver malware.",
                    "Do NOT download, extract, or open this attachment.",
                    f"{filename} ({ctype})",
                )
                break

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
        )

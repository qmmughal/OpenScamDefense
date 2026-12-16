"""Strictly offline URL, Punycode, homograph, and typosquatting analyzer."""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Dict, List, Set, Tuple
from urllib.parse import urlparse

import idna

from openscamdefense.core.models import (
    DetectorResult,
    EvidenceItem,
    Indicator,
    InputType,
    ScamCategory,
    Severity,
)
from openscamdefense.core.security import classify_ip_host, refang_url
from openscamdefense.detectors.base import AnalysisContext, BaseDetector

# Curated global brands & government domains commonly impersonated in scams.
_PROTECTED_DOMAINS: Dict[str, str] = {
    "paypal.com": "PayPal",
    "google.com": "Google",
    "microsoft.com": "Microsoft",
    "apple.com": "Apple",
    "amazon.com": "Amazon",
    "netflix.com": "Netflix",
    "chase.com": "Chase Bank",
    "bankofamerica.com": "Bank of America",
    "wellsfargo.com": "Wells Fargo",
    "citibank.com": "Citibank",
    "usps.com": "USPS",
    "fedex.com": "FedEx",
    "ups.com": "UPS",
    "dhl.com": "DHL",
    "irs.gov": "IRS",
    "ssa.gov": "Social Security Administration",
    "coinbase.com": "Coinbase",
    "binance.com": "Binance",
    "metamask.io": "MetaMask",
    "whatsapp.com": "WhatsApp",
    "instagram.com": "Instagram",
    "facebook.com": "Facebook",
    "linkedin.com": "LinkedIn",
    "github.com": "GitHub",
}

_PROTECTED_BRAND_LABELS = {dom.split(".")[0]: dom for dom in _PROTECTED_DOMAINS}

_URL_SHORTENERS: Set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "tiny.cc",
    "shorturl.at",
    "rebrand.ly",
}

_SUSPICIOUS_TLDS: Set[str] = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "icu",
    "buzz",
    "shop",
    "cfd",
    "sbs",
    "vip",
    "work",
    "rest",
}

_AUTH_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "billing",
    "confirm",
    "wallet",
    "unlock",
    "support",
    "claim",
    "recovery",
}

# Common Cyrillic / Greek / Unicode confusables mapped to ASCII skeletons
_CONFUSABLE_MAP: Dict[str, str] = {
    "а": "a", "А": "a", "α": "a", "Α": "a",
    "в": "b", "В": "b", "β": "b",
    "с": "c", "С": "c", "ϲ": "c",
    "ԁ": "d",
    "е": "e", "Е": "e", "ε": "e", "Ε": "e",
    "ġ": "g", "ɡ": "g",
    "һ": "h", "Н": "h", "Η": "h",
    "і": "i", "І": "i", "ї": "i", "ι": "i", "Ι": "i", "ı": "i",
    "ј": "j", "Ј": "j",
    "к": "k", "К": "k", "κ": "k",
    "ӏ": "l", "ⅼ": "l",
    "м": "m", "М": "m", "Μ": "m",
    "п": "n", "ν": "v",
    "о": "o", "О": "o", "ο": "o", "Ο": "o", "о": "o", "ө": "o",
    "р": "p", "Р": "p", "ρ": "p", "Ρ": "p",
    "ԛ": "q",
    "г": "r",
    "ѕ": "s", "Ѕ": "s",
    "т": "t", "Т": "t", "τ": "t", "Τ": "t",
    "у": "y", "У": "y", "γ": "y", "Υ": "y",
    "х": "x", "Х": "x", "χ": "x", "Χ": "x",
    "ᴢ": "z",
}

_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes (.co.uk, .com.au, .gov.uk)
    if parts[-1] in {"uk", "au", "jp", "nz", "za"} and parts[-2] in {"co", "com", "gov", "org", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _skeleton_ascii(label: str) -> str:
    normalized = unicodedata.normalize("NFKC", label)
    out = []
    for ch in normalized:
        mapped = _CONFUSABLE_MAP.get(ch, ch)
        out.append(mapped.lower())
    skeleton = "".join(out).translate(_LEET_MAP)
    skeleton = skeleton.replace("rn", "m").replace("vv", "w")
    return skeleton


def _has_mixed_scripts(value: str) -> bool:
    scripts: Set[str] = set()
    for ch in value:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "ARMENIAN" in name:
            scripts.add("ARMENIAN")
    return len(scripts) > 1


def _is_official_domain(registrable_domain: str) -> bool:
    return registrable_domain in _PROTECTED_DOMAINS


class OfflineURLDetector(BaseDetector):
    """Analyzes URLs strictly offline for structural deception, homographs, and impersonation."""

    name = "offline_url_analyzer"
    version = "1.0.0"
    supported_inputs = {
        InputType.URL,
        InputType.TEXT,
        InputType.COMBINED,
        InputType.EMAIL,
        InputType.IMAGE,
        InputType.QR,
    }

    def analyze(self, context: AnalysisContext) -> DetectorResult:
        urls_to_check: List[str] = []
        if context.target_url:
            urls_to_check.append(context.target_url)
        for u in context.extracted_urls:
            if u not in urls_to_check:
                urls_to_check.append(u)

        if not urls_to_check:
            return DetectorResult(detector_name=self.name, detector_version=self.version)

        indicators: List[Indicator] = []
        evidence: List[EvidenceItem] = []
        warnings: List[str] = []

        for raw_url in urls_to_check:
            self._inspect_single_url(raw_url, indicators, evidence, warnings)

        return DetectorResult(
            detector_name=self.name,
            detector_version=self.version,
            indicators=indicators,
            evidence=evidence,
            warnings=warnings,
        )

    def _inspect_single_url(
        self,
        raw_url: str,
        indicators: List[Indicator],
        evidence: List[EvidenceItem],
        warnings: List[str],
    ) -> None:
        url = refang_url(raw_url)
        # Ensure scheme so urlparse extracts hostname reliably
        parse_target = url if "://" in url or url.startswith(("javascript:", "data:", "vbscript:", "file:")) else f"https://{url}"
        parsed = urlparse(parse_target)
        scheme = (parsed.scheme or "").lower()

        def _add(
            ind_id: str,
            category: ScamCategory,
            severity: Severity,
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
                    category=category,
                    severity=severity,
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

        # 1. Dangerous non-HTTP schemes
        if scheme in {"javascript", "data", "vbscript", "file"}:
            _add(
                "url_dangerous_scheme",
                ScamCategory.SUSPICIOUS_URL,
                Severity.CRITICAL,
                0.85,
                f"Dangerous '{scheme}:' link scheme",
                "This link uses an executable or local-file URI scheme rather than a standard website address.",
                "Never open or paste this link into your browser address bar.",
                url,
            )
            return

        # 2. Userinfo '@' deception (e.g. https://paypal.com@evil.xyz)
        if "@" in parsed.netloc:
            _add(
                "url_userinfo_deception",
                ScamCategory.PHISHING,
                Severity.CRITICAL,
                0.82,
                "Misleading '@' credential trick in web address",
                "The '@' symbol hides the real destination website after the '@', making a fake site look like a trusted domain before it.",
                "Do not click this link; the text before '@' is not the website you would visit.",
                parsed.netloc,
            )

        host = (parsed.hostname or "").strip(".").lower()
        if not host:
            warnings.append(f"Could not parse host from URL: {url[:80]}")
            return

        # 3. Raw IP / private / loopback / cloud metadata IP checks
        ip_info = classify_ip_host(host)
        if ip_info.get("is_ip"):
            if ip_info.get("is_link_local_metadata") or ip_info.get("is_private_or_reserved"):
                _add(
                    "url_private_or_metadata_ip",
                    ScamCategory.SUSPICIOUS_URL,
                    Severity.HIGH,
                    0.72,
                    "Link points to internal, loopback, or cloud-metadata IP address",
                    "Public websites do not normally send users to private network or metadata IP addresses.",
                    "Do not open this link.",
                    host,
                )
            else:
                _add(
                    "url_raw_ip_host",
                    ScamCategory.SUSPICIOUS_URL,
                    Severity.HIGH,
                    0.65,
                    "Website uses a raw IP address instead of a domain name",
                    "Legitimate banks and services use recognizable domain names rather than raw IP addresses.",
                    "Do not log in or enter payment details on a raw IP web address.",
                    host,
                )
            return

        # 4. IDNA Punycode & Unicode Homograph Checks
        decoded_host = host
        has_punycode = "xn--" in host
        if has_punycode:
            try:
                decoded_host = idna.decode(host)
            except idna.IDNAError:
                _add(
                    "url_malformed_idn",
                    ScamCategory.HOMOGRAPH_IMPERSONATION,
                    Severity.HIGH,
                    0.60,
                    "Malformed internationalized domain name (IDN)",
                    "The Punycode domain failed standard IDNA decoding.",
                    "Avoid opening malformed web addresses.",
                    host,
                )

        if has_punycode or any(ord(ch) > 127 for ch in decoded_host):
            if _has_mixed_scripts(decoded_host) or any(ch in _CONFUSABLE_MAP for ch in decoded_host):
                _add(
                    "url_unicode_homograph",
                    ScamCategory.HOMOGRAPH_IMPERSONATION,
                    Severity.CRITICAL,
                    0.82,
                    "Lookalike Unicode characters (homograph attack) in domain",
                    f"The domain '{decoded_host}' uses non-Latin or confusable characters to visually imitate a trusted brand.",
                    "Do not visit this link or sign in; type the official domain manually.",
                    f"{host} -> {decoded_host}",
                )
            elif has_punycode:
                _add(
                    "url_punycode_idn",
                    ScamCategory.HOMOGRAPH_IMPERSONATION,
                    Severity.MEDIUM,
                    0.35,
                    "Punycode internationalized domain detected",
                    f"The domain uses Punycode ('{host}' -> '{decoded_host}'), which requires extra care to confirm it is not a lookalike.",
                    "Verify the domain spelling carefully before trusting it.",
                    f"{host} -> {decoded_host}",
                )

        registrable = _extract_registrable_domain(decoded_host)
        labels = [lbl for lbl in decoded_host.split(".") if lbl]
        tld = labels[-1] if labels else ""

        # Allow exact official protected domains to bypass impersonation/typosquatting alarms
        is_official = _is_official_domain(registrable)

        if not is_official:
            # 5. Confusable skeleton or edit-distance typosquatting against protected brands
            reg_main_label = registrable.split(".")[0]
            reg_skeleton = _skeleton_ascii(reg_main_label)
            matched_typosquat = False

            for brand_label, official_dom in _PROTECTED_BRAND_LABELS.items():
                brand_name = _PROTECTED_DOMAINS[official_dom]
                if len(brand_label) < 4:
                    # Short brands like 'irs' or 'ups' need exact skeleton or prefix match to avoid false positives
                    if reg_skeleton == brand_label and registrable != official_dom:
                        _add(
                            "url_brand_typosquat",
                            ScamCategory.HOMOGRAPH_IMPERSONATION,
                            Severity.HIGH,
                            0.74,
                            f"Possible {brand_name} lookalike domain",
                            f"'{registrable}' closely resembles official '{official_dom}' on a different domain.",
                            f"Use the real website '{official_dom}' instead.",
                            registrable,
                        )
                        matched_typosquat = True
                        break
                    continue

                dist = _levenshtein(reg_skeleton, brand_label)
                if reg_skeleton == brand_label and registrable != official_dom:
                    _add(
                        "url_brand_lookalike_exact",
                        ScamCategory.HOMOGRAPH_IMPERSONATION,
                        Severity.CRITICAL,
                        0.80,
                        f"Lookalike impersonation of {brand_name}",
                        f"'{registrable}' mimics '{official_dom}' using character substitutions or an alternate domain suffix.",
                        f"Do not sign in; go directly to '{official_dom}'.",
                        registrable,
                    )
                    matched_typosquat = True
                    break
                if 1 <= dist <= 1 or (len(brand_label) >= 7 and dist == 2):
                    _add(
                        "url_brand_typosquat",
                        ScamCategory.HOMOGRAPH_IMPERSONATION,
                        Severity.HIGH,
                        0.72,
                        f"Typosquatted lookalike of {brand_name}",
                        f"'{registrable}' differs from '{official_dom}' by only {dist} character(s), a classic phishing trick.",
                        f"Check spelling carefully and navigate directly to '{official_dom}'.",
                        registrable,
                    )
                    matched_typosquat = True
                    break

            # 6. Brand name embedded inside hyphenated domain or subdomain
            if not matched_typosquat:
                host_skeleton = _skeleton_ascii(decoded_host)
                for brand_label, official_dom in _PROTECTED_BRAND_LABELS.items():
                    if len(brand_label) < 4:
                        continue
                    if brand_label in host_skeleton and not registrable.endswith(official_dom):
                        brand_name = _PROTECTED_DOMAINS[official_dom]
                        _add(
                            "url_brand_subdomain_or_hyphen",
                            ScamCategory.IMPERSONATION,
                            Severity.HIGH,
                            0.68,
                            f"Unofficial domain containing '{brand_name}'",
                            f"The web address includes '{brand_label}' inside '{decoded_host}', but the real owning domain is '{registrable}', not '{official_dom}'.",
                            f"Do not enter credentials; visit '{official_dom}' directly.",
                            decoded_host,
                        )
                        break

        # 7. URL Shortener warning
        if registrable in _URL_SHORTENERS:
            _add(
                "url_shortener_hidden_destination",
                ScamCategory.SUSPICIOUS_URL,
                Severity.MEDIUM,
                0.38,
                "Shortened link hides the true destination",
                f"'{registrable}' redirects to another web address that cannot be seen offline before clicking.",
                "Do not open unexpected shortened links, especially for bank, parcel, or login messages.",
                url,
            )

        # 8. Suspicious TLD paired with auth/payment keywords or deep subdomains
        full_path_and_host = f"{decoded_host}{parsed.path}".lower()
        has_auth_cue = any(kw in full_path_and_host for kw in _AUTH_KEYWORDS)
        if not is_official and tld in _SUSPICIOUS_TLDS:
            weight = 0.58 if has_auth_cue else 0.34
            severity = Severity.HIGH if has_auth_cue else Severity.MEDIUM
            _add(
                "url_suspicious_tld",
                ScamCategory.SUSPICIOUS_URL,
                severity,
                weight,
                f"Low-reputation top-level domain '.{tld}'",
                f"The '.{tld}' domain suffix is frequently abused in short-lived phishing campaigns"
                + (" alongside login/verification keywords." if has_auth_cue else "."),
                "Verify the organization's real website independently.",
                f"{decoded_host}{parsed.path[:60]}",
            )

        # 9. Unencrypted HTTP on login/payment path
        if scheme == "http" and has_auth_cue:
            _add(
                "url_insecure_http_auth",
                ScamCategory.PHISHING,
                Severity.HIGH,
                0.55,
                "Unencrypted HTTP link requesting login or account action",
                "Legitimate login and payment pages use encrypted HTTPS.",
                "Never enter passwords or card details on an 'http://' page.",
                url,
            )

        # 10. Excessive subdomain depth / length / non-standard port / double extension
        if len(labels) >= 5 or len(decoded_host) > 65:
            _add(
                "url_excessive_subdomains",
                ScamCategory.SUSPICIOUS_URL,
                Severity.MEDIUM,
                0.36,
                "Unusually deep or long domain structure",
                f"The host '{decoded_host[:80]}' has {len(labels)} domain segments, a common pattern to obscure the true destination.",
                "Read the domain immediately before the first '/' carefully.",
                decoded_host,
            )

        if parsed.port and parsed.port not in {80, 443}:
            _add(
                "url_non_standard_port",
                ScamCategory.SUSPICIOUS_URL,
                Severity.MEDIUM,
                0.42,
                f"Non-standard web port (:{parsed.port})",
                "Consumer websites rarely ask users to visit non-standard TCP ports.",
                "Avoid opening links with unusual port numbers.",
                f"{decoded_host}:{parsed.port}",
            )

        if re.search(r"\.(?:pdf|doc|docx|jpg|png)\.(?:exe|scr|bat|cmd|msi|vbs|js|apk)$", parsed.path, re.IGNORECASE):
            _add(
                "url_double_extension_payload",
                ScamCategory.SUSPICIOUS_URL,
                Severity.CRITICAL,
                0.85,
                "Disguised executable file download (double extension)",
                "The URL path ends in a hidden executable extension disguised behind a document or image name.",
                "Do not download or run this file.",
                parsed.path,
            )

        # 11. High domain-label entropy (DGA / randomized phishing domain)
        if not is_official and len(reg_main_label) >= 14 and _shannon_entropy(reg_main_label) >= 3.65:
            _add(
                "url_high_entropy_domain",
                ScamCategory.SUSPICIOUS_URL,
                Severity.MEDIUM,
                0.35,
                "Randomized-looking domain name",
                f"The domain label '{reg_main_label}' has high character randomness, typical of throwaway scam domains.",
                "Verify who owns this website before trusting it.",
                registrable,
            )

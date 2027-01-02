"""Strictly offline URL, Punycode, homograph, PSL, and typosquatting analyzer."""

from __future__ import annotations

import math
import re
from typing import Dict, List, Set
from urllib.parse import urlparse

from openscamdefense.core.domain_parser import (
    OfflinePublicSuffixList,
    normalize_and_parse_url,
    skeleton_ascii,
)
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
_PROTECTED_BRAND_LABELS: Dict[str, str] = {dom.split(".")[0]: dom for dom in _PROTECTED_DOMAINS}
# Regional / sibling registrable domains owned by the same brand (e.g. amazon.co.uk, google.de).
# These are official and must never be reported as lookalikes of the primary domain.
_OFFICIAL_DOMAIN_ALIASES: Dict[str, str] = {
    alias: primary
    for primary, aliases in dict(_BRAND_BUNDLE.get("official_domain_aliases", {})).items()  # type: ignore[arg-type]
    for alias in aliases
}
OFFICIAL_REGISTRABLE_DOMAINS: Set[str] = set(_PROTECTED_DOMAINS) | set(_OFFICIAL_DOMAIN_ALIASES)
_OFFICIAL_BRAND_TLDS: Set[str] = set(_BRAND_BUNDLE.get("official_brand_tlds", []))  # type: ignore[arg-type]
_URL_SHORTENERS: Set[str] = set(_BRAND_BUNDLE.get("url_shorteners", []))  # type: ignore[arg-type]
_SUSPICIOUS_TLDS: Set[str] = set(_BRAND_BUNDLE.get("suspicious_tlds", []))  # type: ignore[arg-type]
_AUTH_KEYWORDS: Set[str] = set(_BRAND_BUNDLE.get("auth_keywords", []))  # type: ignore[arg-type]
_DEFAULT_PSL = OfflinePublicSuffixList.from_default()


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


def _is_randomized_domain_label(label: str) -> bool:
    """Detect DGA/throwaway randomized domain labels without flagging long English phrases.

    Plain Shannon entropy grows with string length, so normal 18–25 char hyphenated English
    domains (e.g. ``enable-javascript``, ``firefox-portal-detection``) easily exceed 3.65.
    Requiring digit-mixing, low vowel density, long consonant clusters, or extreme entropy
    eliminates English-phrase false positives while keeping random alphanumeric/hex detection.
    """
    if len(label) < 14:
        return False
    ent = _shannon_entropy(label)
    if ent < 3.55:
        return False
    lower = label.lower()
    digits = sum(ch.isdigit() for ch in lower)
    alpha = [ch for ch in lower if ch.isalpha()]
    vowels = sum(ch in "aeiouy" for ch in alpha)
    vowel_ratio = (vowels / len(alpha)) if alpha else 0.0
    has_consonant_run = bool(re.search(r"[bcdfghjklmnpqrstvwxz]{5,}", lower))
    return (
        (digits >= 2 and ent >= 3.55)
        or (vowel_ratio < 0.22 and ent >= 3.60)
        or (has_consonant_run and ent >= 3.65)
        or ent >= 4.15
    )


def _extract_registrable_domain(host: str) -> str:
    reg, _, _ = _DEFAULT_PSL.extract_registrable(host)
    return reg


def _skeleton_ascii(label: str) -> str:
    return skeleton_ascii(label)


def _is_official_domain(registrable_domain: str, tld: str = "") -> bool:
    return registrable_domain in OFFICIAL_REGISTRABLE_DOMAINS or (bool(tld) and tld in _OFFICIAL_BRAND_TLDS)


class OfflineURLDetector(BaseDetector):
    """Analyzes URLs strictly offline for structural deception, homographs, and impersonation."""

    name = "offline_url_analyzer"
    version = "2.0.0"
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
        info = normalize_and_parse_url(raw_url, psl=_DEFAULT_PSL)
        url = info.cleaned_url
        parsed = urlparse(url if "://" in url or url.startswith(("javascript:", "data:", "vbscript:", "file:")) else f"https://{url}")
        scheme = info.scheme

        def _add(
            ind_id: str,
            category: ScamCategory,
            severity: Severity,
            weight: float,
            title: str,
            explanation: str,
            action: str,
            snippet: str,
            correlation_group: str = "url_structure",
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
                    correlation_group=correlation_group,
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
                correlation_group="dangerous_scheme",
            )
            return

        # 2. Userinfo '@' deception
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
                correlation_group="credential_harvest",
            )

        host = info.raw_host
        if not host:
            warnings.append(f"Could not parse host from URL: {url[:80]}")
            return

        # 3. Raw IP / private / loopback / cloud metadata / IPv4-mapped IPv6 checks
        if info.is_ip:
            ip_info = info.ip_info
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
                    correlation_group="ip_host",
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
                    correlation_group="ip_host",
                )
            return

        decoded_host = info.unicode_host
        if info.idn_error:
            _add(
                "url_malformed_idn",
                ScamCategory.HOMOGRAPH_IMPERSONATION,
                Severity.HIGH,
                0.60,
                "Malformed internationalized domain name (IDN)",
                "The Punycode domain failed standard IDNA decoding.",
                "Avoid opening malformed web addresses.",
                host,
                correlation_group="homograph",
            )

        # Only flag IDNs when mixed scripts are present (do NOT classify valid single-script IDNs as malicious)
        if info.is_idn and info.has_mixed_scripts:
            _add(
                "url_unicode_homograph",
                ScamCategory.HOMOGRAPH_IMPERSONATION,
                Severity.CRITICAL,
                0.82,
                "Lookalike Unicode characters (homograph attack) in domain",
                f"The domain '{decoded_host}' mixes character scripts to visually imitate a trusted brand.",
                "Do not visit this link or sign in; type the official domain manually.",
                f"{host} -> {decoded_host}",
                correlation_group="homograph",
            )

        registrable = info.registrable_domain
        labels = [lbl for lbl in decoded_host.split(".") if lbl]
        tld = info.tld
        is_official = _is_official_domain(registrable, tld)
        reg_main_label = registrable.split(".")[0] if registrable else ""

        if not is_official and reg_main_label:
            reg_skeleton = skeleton_ascii(reg_main_label)
            matched_typosquat = False

            for brand_label, official_dom in _PROTECTED_BRAND_LABELS.items():
                brand_name = _PROTECTED_DOMAINS[official_dom]
                if len(brand_label) < 4:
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
                            correlation_group="homograph",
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
                        correlation_group="homograph",
                    )
                    matched_typosquat = True
                    break
                if tld in {"gov", "mil"} and not official_dom.endswith(f".{tld}"):
                    continue
                if dist == 1 or (dist == 2 and (len(brand_label) >= 7 or (info.is_idn and len(brand_label) >= 6))):
                    _add(
                        "url_brand_typosquat",
                        ScamCategory.HOMOGRAPH_IMPERSONATION,
                        Severity.HIGH,
                        0.72,
                        f"Typosquatted lookalike of {brand_name}",
                        f"'{registrable}' differs from '{official_dom}' by only {dist} character(s), a classic phishing trick.",
                        f"Check spelling carefully and navigate directly to '{official_dom}'.",
                        registrable,
                        correlation_group="homograph",
                    )
                    matched_typosquat = True
                    break

            if not matched_typosquat:
                host_skeleton = info.skeleton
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
                            correlation_group="brand_impersonation",
                        )
                        break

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

        full_path_and_host = f"{decoded_host}{info.path}".lower()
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
                f"{decoded_host}{info.path[:60]}",
            )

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

        if info.port and info.port not in {80, 443}:
            _add(
                "url_non_standard_port",
                ScamCategory.SUSPICIOUS_URL,
                Severity.MEDIUM,
                0.42,
                f"Non-standard web port (:{info.port})",
                "Consumer websites rarely ask users to visit non-standard TCP ports.",
                "Avoid opening links with unusual port numbers.",
                f"{decoded_host}:{info.port}",
            )

        if re.search(r"\.(?:pdf|doc|docx|jpg|png)\.(?:exe|scr|bat|cmd|msi|vbs|js|apk)$", info.path, re.IGNORECASE):
            _add(
                "url_double_extension_payload",
                ScamCategory.SUSPICIOUS_URL,
                Severity.CRITICAL,
                0.85,
                "Disguised executable file download (double extension)",
                "The URL path ends in a hidden executable extension disguised behind a document or image name.",
                "Do not download or run this file.",
                info.path,
                correlation_group="malware_delivery",
            )

        if not is_official and _is_randomized_domain_label(reg_main_label):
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
